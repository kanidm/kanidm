import * as v from "valibot";

/** No answer from Kanidm. The outcome of a request that makes a change is unknown. */
export class ServerUnreachableError extends Error {
  override name = "ServerUnreachableError";
  /** Identifies the request in the server's logs, if the connection was lost after an answer began. */
  readonly operationId: string | null;

  constructor(
    message?: string,
    { cause, operationId = null }: { cause?: unknown; operationId?: string | null } = {},
  ) {
    super(message, { cause });
    this.operationId = operationId;
  }
}

/** Kanidm answered with an error. */
export class ApiError extends Error {
  override name = "ApiError";
  readonly status: number;
  /** Identifies the request in the server's logs. */
  readonly operationId: string | null;
  /** The name of the server's `OperationError`, if it sent one. */
  readonly code: string | null;
  /** What the server sent with the name. Validate it before use. */
  readonly details: unknown;

  constructor(
    status: number,
    operationId: string | null,
    code: string | null = null,
    details?: unknown,
  ) {
    super(`The server returned status ${status}`);
    this.status = status;
    this.operationId = operationId;
    this.code = code;
    this.details = details;
  }
}

/** Whether the server says that the user must not see something, or that it is not there. */
export const isRefused = (error: unknown): error is ApiError =>
  error instanceof ApiError && (error.status === 403 || error.status === 404);

/** Kanidm answered with something that this client does not understand. */
export class InvalidResponseError extends Error {
  override name = "InvalidResponseError";
  readonly operationId: string | null;

  constructor(operationId: string | null, cause: unknown) {
    super("The server returned an unexpected response", { cause });
    this.operationId = operationId;
  }
}

const TIMEOUT_MS = 15_000;

/** The code of an error whose details are the names of the attributes that are already in use. */
export const NOT_UNIQUE = "attributeuniqueness";

const OperationError = v.union([
  v.pipe(
    v.string(),
    v.transform((code) => ({ code, details: undefined as unknown })),
  ),
  // Only this one has another form.
  v.pipe(
    v.strictObject({ error: v.string(), conflicting_attributes: v.array(v.string()) }),
    v.transform((value) => ({ code: NOT_UNIQUE, details: value.conflicting_attributes })),
  ),
  // The name is the only key.
  v.pipe(
    v.record(v.string(), v.unknown()),
    v.transform((value) => Object.entries(value)),
    v.strictTuple([v.strictTuple([v.string(), v.unknown()])]),
    v.transform(([[code, details]]) => ({ code, details })),
  ),
]);

function parseError(body: string): { code: string | null; details: unknown } {
  try {
    return v.parse(OperationError, JSON.parse(body));
  } catch {
    return { code: null, details: undefined };
  }
}

type Method = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
type Path = `/v1/${string}` | `/scim/v1/${string}`;

interface RequestOptions {
  /**
   * Sent as JSON, unless it is a form with a file. It can hold a password, so it must not become part
   * of an error.
   */
  body?: unknown;
  signal?: AbortSignal;
  /** The answer holds a secret, so an error must not keep any of it. */
  hasSecret?: boolean;
  /** Send the request even if the page is closed. */
  keepalive?: boolean;
  /** How long to wait for the answer, for a request that is large. */
  timeout?: number;
}

interface Answer<Data> {
  data: Data;
  /** Identifies the request in the server's logs. */
  operationId: string | null;
}

/**
 * Send a request to the HTTP API. The browser adds the session cookie, which scripts can't read.
 *
 * Errors other than those above mean that `signal` was aborted.
 */
export async function request<Schema extends v.GenericSchema>(
  method: Method,
  path: Path,
  schema: Schema,
  options: RequestOptions = {},
): Promise<v.InferOutput<Schema>> {
  return (await requestWithOperationId(method, path, schema, options)).data;
}

/** The same as `request`, for an answer that the user may have to report. */
export async function requestWithOperationId<Schema extends v.GenericSchema>(
  method: Method,
  path: Path,
  schema: Schema,
  {
    body,
    signal,
    hasSecret = false,
    keepalive = false,
    timeout: wait = TIMEOUT_MS,
  }: RequestOptions = {},
): Promise<Answer<v.InferOutput<Schema>>> {
  const timeout = AbortSignal.timeout(wait);
  const unreachable = (cause: unknown, id: string | null = null): never => {
    signal?.throwIfAborted();
    throw new ServerUnreachableError("The server did not answer", { cause, operationId: id });
  };

  const isForm = body instanceof FormData;
  const response = await fetch(path, {
    method,
    headers: {
      Accept: "application/json",
      // The browser adds the type of a form.
      ...(body !== undefined && !isForm && { "Content-Type": "application/json" }),
    },
    ...(body !== undefined && { body: isForm ? body : JSON.stringify(body) }),
    cache: "no-store",
    credentials: "same-origin",
    redirect: "error",
    keepalive,
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
  }).catch((cause: unknown) => unreachable(cause));

  // An error is known from here on, even if the connection is lost before the end of the body.
  // Every response from Kanidm has this, so without it the error came from a proxy.
  const operationId = response.headers.get("X-KANIDM-OPID");
  if (response.status >= 500 && !operationId) {
    throw new ServerUnreachableError(`A proxy returned status ${response.status}`);
  }
  if (!response.ok) {
    const { code, details } = parseError(await response.text().catch(() => ""));
    signal?.throwIfAborted();
    throw new ApiError(response.status, operationId, code, details);
  }

  const text = await response.text().catch((cause: unknown) => unreachable(cause, operationId));
  try {
    return { data: v.parse(schema, JSON.parse(text)), operationId };
  } catch (cause) {
    throw new InvalidResponseError(operationId, hasSecret ? "The cause is not kept" : cause);
  }
}
