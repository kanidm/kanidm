import { useQueryClient } from "@tanstack/react-query";
import { ApiError, InvalidResponseError, ServerUnreachableError } from "@/api/request";
import { refreshSession } from "@/session/queries";
import { useSession } from "@/session/SessionGate";

/** The change was not sent, because the session could not be confirmed or is another one. */
export class SessionCheckError extends Error {
  override name = "SessionCheckError";

  constructor(cause?: unknown) {
    super("Could not confirm the session before the change", { cause });
  }
}

/** Whether the server can have made the change that failed with this error. */
export const isUnconfirmed = (error: Error): boolean =>
  error instanceof ServerUnreachableError ||
  error instanceof InvalidResponseError ||
  (error instanceof ApiError && error.status >= 500);

/** Whether the server says that what the change is about is not there, or is different now. */
export const isChanged = (error: Error): boolean =>
  error instanceof ApiError && (error.status === 404 || error.status === 409);

/**
 * Returns a function to call just before a change. Somebody else can have signed in with another
 * tab, and the server can't know that the change was not theirs. It checks everything else itself.
 */
export function useConfirmSession(): () => Promise<void> {
  const client = useQueryClient();
  const { uuid, expires_at } = useSession();
  return async () => {
    const current = await refreshSession(client).catch((error: unknown) => {
      // Nothing was sent, so this has to look different from an error of the change.
      throw new SessionCheckError(error);
    });
    if (
      current.state !== "authenticated" ||
      current.uuid !== uuid ||
      current.expires_at !== expires_at
    ) {
      throw new SessionCheckError();
    }
  };
}
