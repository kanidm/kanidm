import { CancelledError, queryOptions, type QueryClient } from "@tanstack/react-query";
import { getBranding, type Branding } from "@/api/branding";
import { ENTRIES_KEY } from "@/entry/queries";

/** An answer to a read of the branding. */
export interface Read {
  branding: Branding;
  /**
   * This has a higher number whenever the branding is different from that of the read before. It does
   * not go back if the first branding returns. Components don't necessarily see each answer, so this is
   * the only way for them to know that there was something else in between.
   */
  epoch: number;
}

let lastEpoch = 0;

const queryKey = [...ENTRIES_KEY, "branding"];

/**
 * The answer that each read got. The client calls the function with the same signal when it tries a
 * read again, and with another one for a read that takes its place.
 */
const answers = new WeakMap<AbortSignal, Read>();

async function read(client: QueryClient, signal: AbortSignal): Promise<Read> {
  const branding = await getBranding(signal);
  const last = client.getQueryData<Read>(queryKey);
  // The revision says what the content is, but not whether the server can show it.
  const isSame =
    last?.branding.state === branding.state && last.branding.revision === branding.revision;
  if (!isSame) {
    lastEpoch += 1;
  }
  const answer = { branding, epoch: isSame ? last.epoch : lastEpoch };
  answers.set(signal, answer);
  return answer;
}

/**
 * What is published of the branding, with its pictures. It is the same whether editing is unlocked or
 * not, so there is only ever one answer to keep or to forget. What the user can do with it is a part
 * of `domainQuery`.
 */
export const brandingQuery = queryOptions({
  queryKey,
  queryFn: ({ client, signal }) => read(client, signal),
});

/**
 * Read the branding now, because the user asked for that. Returns whether the answer is that of this
 * read. Another one can take its place, for example after a change to something else. The query client
 * then returns the answer of that, which does not say what the user asked for.
 */
export async function loadBranding(client: QueryClient): Promise<boolean> {
  // The client would otherwise wait for a read that began before this.
  await client.cancelQueries({ queryKey });
  const own: { signal?: AbortSignal } = {};
  try {
    const answer = await client.fetchQuery({
      ...brandingQuery,
      // This always gets the first attempt. A component that is rendered meanwhile gives the client the
      // usual function back, which then gets the next one.
      queryFn: ({ signal }) => {
        own.signal ??= signal;
        return read(client, signal);
      },
    });
    // The client returns just what the function did. Two reads can have the same epoch.
    return own.signal !== undefined && answer === answers.get(own.signal);
  } catch (error) {
    if (error instanceof CancelledError) {
      return false;
    }
    throw error;
  }
}
