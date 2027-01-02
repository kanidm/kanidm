import { isOutdated } from "@/api/branding";
import { ApiError, InvalidResponseError, ServerUnreachableError } from "@/api/request";
import type { Event } from "./model";

/**
 * What an error says about a request to publish or reset. Only some answers say that the server has not
 * made the change. It can have done so before any other error, and can still do so without an answer.
 */
export function outcomeOf(
  error: unknown,
): Extract<Event, { type: "outdated" | "refused" | "lost" }> {
  if (isOutdated(error)) {
    return { type: "outdated" };
  }
  if (error instanceof ApiError) {
    const { status, code } = error;
    // The server says the second before its upgrade is complete, and has changed nothing then.
    if ((status >= 400 && status < 500) || (status === 503 && code === "temporarilyunavailable")) {
      return { type: "refused" };
    }
  }
  const hasId =
    error instanceof ApiError ||
    error instanceof InvalidResponseError ||
    error instanceof ServerUnreachableError;
  return { type: "lost", operationId: hasId ? error.operationId : null };
}
