import {
  QueryObserver,
  defaultScheduler,
  notifyManager,
  type QueryClient,
} from "@tanstack/react-query";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "@/api/request";
import type { Theme } from "@/api/branding";
import { ENTRIES_KEY } from "@/entry/queries";
import { createQueryClient } from "@/session/queries";
import { EMPTY_MODEL, canSend, reduce, type Model } from "./model";
import { brandingQuery, loadBranding, type Read } from "./query";

const A: Theme = { format: 1, layout: "split" };
const B: Theme = { format: 1, surface: "paper" };
const REVISIONS = new Map<Theme | null, string>([
  [A, "a".repeat(64)],
  [B, "b".repeat(64)],
  [null, "a".repeat(64)],
]);

const { queryKey } = brandingQuery;

/** A request that waits for its answer until the test gives one. */
interface Waiting {
  signal: AbortSignal;
  /** Null is branding that the server can't show. It has the revision of A. */
  answer: (theme: Theme | null) => void;
  fail: (status?: number) => void;
}
let waiting: Waiting[];
let client: QueryClient;

const respond = (body: unknown, status = 200) =>
  Response.json(body, { status, headers: { "X-KANIDM-OPID": "1" } });

/** The request at this place, once it has been sent. */
const request = async (index: number): Promise<Waiting> => {
  await vi.waitFor(() => expect(waiting.length).toBeGreaterThan(index));
  const found = waiting[index];
  if (!found) {
    throw new Error("There is no such request");
  }
  return found;
};
const last = () => client.getQueryData<Read>(queryKey);

beforeEach(() => {
  client = createQueryClient();
  waiting = [];
  vi.stubGlobal(
    "fetch",
    (_path: string, { signal }: { signal: AbortSignal }) =>
      new Promise<Response>((resolve, reject) => {
        signal.addEventListener("abort", () => reject(signal.reason));
        waiting.push({
          signal,
          answer: (theme) => {
            const state = theme ? "ready" : "unavailable";
            resolve(respond({ state, revision: REVISIONS.get(theme), theme }));
          },
          fail: (status) =>
            status ? resolve(respond("backend", status)) : reject(new TypeError("No connection")),
        });
      }),
  );
});

/** A page that shows the branding, and everything that it gets to see. */
async function show(theme: Theme | null) {
  const seen: Read[] = [];
  const observer = new QueryObserver(client, brandingQuery);
  // `useQuery` also gets to know of it later, and then takes what there is.
  const look = notifyManager.batchCalls(() => {
    const { data } = observer.getCurrentResult();
    if (data && seen.at(-1) !== data) {
      seen.push(data);
    }
  });
  observer.subscribe(look);
  (await request(0)).answer(theme);
  await vi.waitFor(() => expect(seen).toHaveLength(1));
  return { seen, observer };
}

describe("a read", () => {
  it("has a higher number if the branding is different from the one before", async () => {
    await show(A);
    const first = last()?.epoch ?? 0;
    const steps: number[] = [];
    for (const [index, theme] of [A, null, null, A, B, B, A].entries()) {
      const isDone = client.refetchQueries({ queryKey });
      (await request(index + 1)).answer(theme);
      await isDone;
      steps.push((last()?.epoch ?? 0) - first);
    }
    expect(steps).toEqual([0, 1, 1, 2, 3, 3, 4]);
  });

  it("has a higher number after the user could not see the branding", async () => {
    await show(A);
    const first = last()?.epoch ?? 0;
    client.removeQueries({ queryKey });
    const isDone = client.fetchQuery(brandingQuery);
    (await request(1)).answer(A);
    expect((await isDone).epoch).toBeGreaterThan(first);
  });

  it("does not end a confirmation if the branding is the same", async () => {
    const { seen } = await show(A);
    for (const index of [1, 2]) {
      const isDone = client.refetchQueries({ queryKey });
      (await request(index)).answer(A);
      await isDone;
    }
    const isOwn = loadBranding(client);
    (await request(3)).answer(A);
    expect(await isOwn).toBe(true);
    // There is nothing new to see.
    await new Promise((resolve) => setTimeout(resolve));
    expect(seen).toHaveLength(1);
  });

  it("ends a confirmation, even if the page only sees the last of several", async () => {
    const { seen } = await show(A);
    const loaded = (model: Model, read: Read) => reduce(model, { type: "loaded", ...read });
    const asked = reduce(seen.reduce(loaded, EMPTY_MODEL), { type: "asked", kind: "reset" });
    expect(canSend(asked)).toBe(true);

    // The client tells the page later, when both answers are there already.
    const later: (() => void)[] = [];
    notifyManager.setScheduler((tell) => later.push(tell));
    for (const [index, theme] of [B, A].entries()) {
      const isDone = client.refetchQueries({ queryKey });
      (await request(index + 1)).answer(theme);
      await isDone;
      expect(last()?.branding.theme).toEqual(theme);
    }
    notifyManager.setScheduler(defaultScheduler);
    later.forEach((tell) => tell());
    await vi.waitFor(() => expect(seen.at(-1)?.epoch).toBe(last()?.epoch));
    expect(seen.map(({ branding }) => branding.theme)).toEqual([A, A]);

    const model = seen.reduce(loaded, asked);
    expect(model.confirm?.isStale).toBe(true);
    expect(canSend(model)).toBe(false);
  });
});

describe("a read that the user has asked for", () => {
  it("is the one that succeeds", async () => {
    const { seen } = await show(A);
    const isOwn = loadBranding(client);
    (await request(1)).answer(B);
    expect(await isOwn).toBe(true);
    await vi.waitFor(() => expect(seen.at(-1)?.branding.theme).toEqual(B));
  });

  it("does not wait for one that began before", async () => {
    await show(A);
    void client.refetchQueries({ queryKey });
    const before = await request(1);
    const isOwn = loadBranding(client);
    const own = await request(2);
    expect(before.signal.aborted).toBe(true);
    before.answer(A);
    own.answer(B);
    expect(await isOwn).toBe(true);
    expect(last()?.branding.theme).toEqual(B);
  });

  it("is still that after the client has tried again", async () => {
    await show(A);
    const isOwn = loadBranding(client);
    (await request(1)).fail();
    await vi.waitFor(() => expect(waiting).toHaveLength(3), { timeout: 3000 });
    (await request(2)).answer(B);
    expect(await isOwn).toBe(true);
  });

  it.each([
    ["the same", A],
    ["something else", B],
  ])("is not the one that takes its place and has %s", async (_, theme) => {
    await show(A);
    const isOwn = loadBranding(client);
    const own = await request(1);
    // A change to something else has ended, as in `useChange`.
    void client.invalidateQueries({ queryKey: ENTRIES_KEY });
    const next = await request(2);
    expect(own.signal.aborted).toBe(true);
    own.answer(A);
    next.answer(theme);
    expect(await isOwn).toBe(false);
    expect(last()?.branding.theme).toEqual(theme);
    // The user can do it again.
    const isOwnNow = loadBranding(client);
    (await request(3)).answer(theme);
    expect(await isOwnNow).toBe(true);
  });

  it("is still that if a component is rendered before the client tries again", async () => {
    const { observer } = await show(A);
    for (const theme of [A, B]) {
      const sent = waiting.length;
      const isOwn = loadBranding(client);
      (await request(sent)).fail();
      await vi.waitFor(() => expect(client.getQueryState(queryKey)?.fetchFailureCount).toBe(1));
      // `useQuery` does this after each render. The next attempt is then the usual function.
      observer.setOptions({ ...brandingQuery });
      await vi.waitFor(() => expect(waiting).toHaveLength(sent + 2), { timeout: 3000 });
      (await request(sent + 1)).answer(theme);
      expect(await isOwn).toBe(true);
      expect(last()?.branding.theme).toEqual(theme);
    }
  });

  it("is not the one that takes its place just after it was answered", async () => {
    const text = JSON.stringify({ state: "ready", revision: REVISIONS.get(A), theme: A });
    const results = new Set<boolean>();
    // The client only has the answer some steps after the function does.
    for (let steps = 0; steps < 40; steps += 1) {
      client = createQueryClient();
      const signals: AbortSignal[] = [];
      vi.stubGlobal("fetch", (_path: string, { signal }: { signal: AbortSignal }) => {
        signals.push(signal);
        const headers = new Headers({ "X-KANIDM-OPID": "1" });
        return Promise.resolve({
          ok: true,
          status: 200,
          headers,
          text: () => Promise.resolve(text),
        });
      });
      await client.fetchQuery(brandingQuery);
      const isOwn = loadBranding(client);
      while (signals.length < 2) {
        await Promise.resolve();
      }
      for (let step = 0; step < steps; step += 1) {
        await Promise.resolve();
      }
      void client.refetchQueries({ queryKey });
      const result = await isOwn;
      expect(result, `after ${steps} steps`).toBe(signals[1]?.aborted === false);
      results.add(result);
    }
    expect(results).toEqual(new Set([true, false]));
  });

  it("is not the one after that either", async () => {
    await show(A);
    const isOwn = loadBranding(client);
    await request(1);
    for (const index of [2, 3]) {
      void client.invalidateQueries({ queryKey: ENTRIES_KEY });
      await request(index);
    }
    (await request(3)).answer(A);
    expect(await isOwn).toBe(false);
  });

  it("is over once the user can't see the branding", async () => {
    await show(A);
    const isOwn = loadBranding(client);
    await request(1);
    client.removeQueries({ queryKey });
    expect(await isOwn).toBe(false);
  });

  it("is over if something else ends it", async () => {
    await show(A);
    const isOwn = loadBranding(client);
    await request(1);
    await client.cancelQueries({ queryKey });
    expect(await isOwn).toBe(false);
    expect(last()?.branding.theme).toEqual(A);
  });

  it("can fail", async () => {
    await show(A);
    const isOwn = loadBranding(client);
    (await request(1)).fail(500);
    await expect(isOwn).rejects.toBeInstanceOf(ApiError);
    expect(last()?.branding.theme).toEqual(A);
  });
});
