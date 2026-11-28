import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { ApiClientError, apiFetch, apiJson, setUnauthorizedHandler } from "../src/api/client.ts";

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
  setUnauthorizedHandler(null);
});

test("apiFetch invokes unauthorized handler on 401", async () => {
  let called = 0;
  setUnauthorizedHandler(() => {
    called += 1;
  });
  globalThis.fetch = async () => new Response(null, { status: 401 });

  const res = await apiFetch("/api/config");
  assert.equal(res.status, 401);
  assert.equal(called, 1);
});

test("apiFetch does not invoke unauthorized handler on 200", async () => {
  let called = 0;
  setUnauthorizedHandler(() => {
    called += 1;
  });
  globalThis.fetch = async () => new Response("{}", { status: 200 });

  const res = await apiFetch("/api/config");
  assert.equal(res.status, 200);
  assert.equal(called, 0);
});

test("apiJson parses JSON on ok response and throws ApiClientError on error", async () => {
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  const data = await apiJson("/api/health");
  assert.deepEqual(data, { ok: true });

  globalThis.fetch = async () => new Response("bad request", { status: 400 });
  await assert.rejects(
    () => apiJson("/api/config"),
    (err) => err instanceof ApiClientError && err.status === 400 && err.message === "bad request",
  );
});
