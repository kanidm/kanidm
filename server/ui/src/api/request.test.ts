import * as v from "valibot";
import { describe, expect, it, vi } from "vitest";
import { ApiError, InvalidResponseError, ServerUnreachableError, request } from "./request";

const OPERATION_ID = "2b7f3d0e-6c1b-4b52-9d0b-0c5a3f1f9a11";

function respond(body: string, status = 200, fromKanidm = true) {
  const headers = fromKanidm ? { "X-KANIDM-OPID": OPERATION_ID } : {};
  const fetch = vi.fn<typeof globalThis.fetch>(async () => new Response(body, { status, headers }));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

const get = () => request("GET", "/v1/test", v.object({ value: v.number() }));

describe("request", () => {
  it("returns a valid response, and never uses the browser's cache", async () => {
    const fetch = respond('{"value":1,"new_field":true}');
    expect(await get()).toEqual({ value: 1 });
    expect(fetch).toHaveBeenCalledWith(
      "/v1/test",
      expect.objectContaining({
        cache: "no-store",
        credentials: "same-origin",
        redirect: "error",
      }),
    );
  });

  it.each(['{"value":"1"}', "{}", "null", "", "<!doctype html>"])(
    "rejects the unexpected response %j",
    async (body) => {
      respond(body);
      const error = await get().catch((e: unknown) => e);
      expect(error).toBeInstanceOf(InvalidResponseError);
      expect(error).toHaveProperty("operationId", OPERATION_ID);
    },
  );

  it("sends a body as JSON", async () => {
    const fetch = respond("null");
    await request("POST", "/v1/test", v.null(), { body: { password: "secret" } });
    expect(fetch).toHaveBeenCalledWith(
      "/v1/test",
      expect.objectContaining({
        method: "POST",
        headers: { Accept: "application/json", "Content-Type": "application/json" },
        body: '{"password":"secret"}',
      }),
    );
  });

  it.each([
    ['"invalidsessionstate"', "invalidsessionstate"],
    ['{"invalidauthstate":"session already finalised!"}', "invalidauthstate"],
    ['{"error":"a","conflicting_attributes":[]}', "attributeuniqueness"],
    ['{"a":1,"b":2}', null],
    ["null", null],
    ["Internal error", null],
  ])("reads the name of the error %s", async (body, code) => {
    respond(body, 500);
    await expect(get()).rejects.toMatchObject({ status: 500, code });
  });

  it("reads what the server sent with the name of an error", async () => {
    respond('{"passwordquality":["badlisted",{"tooshort":10}]}', 400);
    await expect(get()).rejects.toHaveProperty("details", ["badlisted", { tooshort: 10 }]);
    respond('{"error":"Attribute uniqueness error","conflicting_attributes":["name"]}', 409);
    await expect(get()).rejects.toHaveProperty("details", ["name"]);
  });

  it("knows which request it was if the connection is lost during the answer", async () => {
    const answer = (isFromKanidm: boolean) =>
      vi.stubGlobal("fetch", async () => {
        const body = new ReadableStream({
          start: (controller) => controller.enqueue(new TextEncoder().encode('{"val')),
          pull: (controller) => controller.error(new TypeError("The connection was lost")),
        });
        const headers = new Headers(isFromKanidm ? { "X-KANIDM-OPID": OPERATION_ID } : {});
        return new Response(body, { headers });
      });
    for (const isFromKanidm of [true, false]) {
      answer(isFromKanidm);
      const error = await get().catch((e: unknown) => e);
      expect(error).toBeInstanceOf(ServerUnreachableError);
      expect(error).toHaveProperty("operationId", isFromKanidm ? OPERATION_ID : null);
    }
    vi.stubGlobal("fetch", () => Promise.reject(new TypeError("No connection")));
    await expect(get()).rejects.toMatchObject({ operationId: null });
  });

  it("does not keep an unexpected response that can have a secret", async () => {
    respond('{"value":"synthetic-secret"}');
    const schema = v.object({ value: v.number() });
    const error = await request("GET", "/v1/test", schema, { hasSecret: true }).catch(
      (e: unknown) => e,
    );
    expect(error).toHaveProperty("cause", "The cause is not kept");
  });

  it.each([401, 403, 500, 503])("reports status %i from Kanidm", async (status) => {
    respond('"accessdenied"', status);
    const error = await get().catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(error).toMatchObject({ status, operationId: OPERATION_ID });
  });

  it("reports an error from a proxy as unreachable", async () => {
    respond("Bad gateway", 502, false);
    await expect(get()).rejects.toBeInstanceOf(ServerUnreachableError);
  });

  it("reports an error from Kanidm if the connection is lost before the end of the body", async () => {
    const respondPartly = (status: number) =>
      vi.stubGlobal("fetch", async () => {
        const body = new ReadableStream({
          start: (stream) => stream.error(new TypeError("network error")),
        });
        return new Response(body, { status, headers: { "X-KANIDM-OPID": OPERATION_ID } });
      });
    respondPartly(500);
    await expect(get()).rejects.toMatchObject({ status: 500, operationId: OPERATION_ID });
    respondPartly(200);
    await expect(get()).rejects.toBeInstanceOf(ServerUnreachableError);
  });

  it("reports a network failure as unreachable", async () => {
    vi.stubGlobal("fetch", async () => Promise.reject(new TypeError("Failed to fetch")));
    await expect(get()).rejects.toBeInstanceOf(ServerUnreachableError);
  });

  it("does not report a cancelled request as unreachable", async () => {
    const controller = new AbortController();
    vi.stubGlobal("fetch", async (_: string, init: RequestInit) => {
      expect(init.signal?.aborted).toBe(false);
      controller.abort();
      expect(init.signal?.aborted).toBe(true);
      init.signal?.throwIfAborted();
    });
    await expect(
      request("GET", "/v1/test", v.null(), { signal: controller.signal }),
    ).rejects.toHaveProperty("name", "AbortError");
  });
});

describe("the deadline", () => {
  const getWithin = (timeout: number) =>
    request("GET", "/v1/test", v.object({ value: v.number() }), { timeout });

  it("is 15 seconds", async () => {
    respond('{"value":1}');
    const timeout = vi.spyOn(AbortSignal, "timeout");
    await get();
    expect(timeout).toHaveBeenCalledWith(15_000);
    timeout.mockRestore();
  });

  it("ends a request to a server that doesn't answer", async () => {
    vi.stubGlobal(
      "fetch",
      (_: string, { signal }: RequestInit) =>
        new Promise((_resolve, reject) => {
          signal?.addEventListener("abort", () => reject(signal.reason));
        }),
    );
    await expect(getWithin(50)).rejects.toBeInstanceOf(ServerUnreachableError);
  });

  it("ends an answer that stops in the middle", async () => {
    vi.stubGlobal("fetch", async (_: string, { signal }: RequestInit) => {
      const body = new ReadableStream({
        start: (controller) => {
          controller.enqueue(new TextEncoder().encode('{"value":'));
          signal?.addEventListener("abort", () => controller.error(signal.reason));
        },
      });
      return new Response(body, { headers: { "X-KANIDM-OPID": OPERATION_ID } });
    });
    await expect(getWithin(50)).rejects.toBeInstanceOf(ServerUnreachableError);
  });
});
