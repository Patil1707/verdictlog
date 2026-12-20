import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { Fingerprinter, Verdictlog, VerdictlogError, pythonJson, sha256Hex } from "../dist/index.js";

// Made by the Python client (verdictlog.client.Fingerprinter); both clients must agree.
const vectors = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8"));

for (const c of vectors.cases) {
  test(`fingerprint matches Python: ${c.name}`, () => {
    const fp = new Fingerprinter(vectors.secret);
    assert.equal(fp.digest(c.value, c.purpose ?? undefined), c.digest);
  });
}

test("short secrets and bad purposes are refused", () => {
  assert.throws(() => new Fingerprinter("too short"), /32 bytes/);
  assert.throws(() => new Fingerprinter("s".repeat(32)).digest("x", "Bad Purpose"), /purpose/);
});

test("pythonJson sorts nested keys and escapes non-ASCII", () => {
  assert.equal(pythonJson({ b: { d: 1, c: [true, null] }, a: "é" }), '{"a":"\\u00e9","b":{"c":[true,null],"d":1}}');
  assert.throws(() => pythonJson(Number.NaN), /NaN/);
});

test("sha256Hex", () => {
  assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
});

function fakeFetch(responses) {
  const calls = [];
  const impl = async (url, init) => {
    calls.push({ url, init });
    const r = responses.shift();
    return new Response(r.body === undefined ? null : JSON.stringify(r.body), { status: r.status });
  };
  return { impl, calls };
}

test("log sends the event with auth and an idempotency key", async () => {
  const f = fakeFetch([{ status: 200, body: { entry: { seq: 1 } } }]);
  const vl = new Verdictlog({ apiKey: "vl_k", baseUrl: "http://ledger/", fetch: f.impl, retries: 0 });
  const event = { type: "decision.proposed", subject: "case-1", actor: { type: "system", id: "s" } };
  assert.deepEqual(await vl.log("prior auth", event, "idem-1"), { entry: { seq: 1 } });
  const { url, init } = f.calls[0];
  assert.equal(url, "http://ledger/v1/streams/prior%20auth/events");
  assert.equal(init.headers.Authorization, "Bearer vl_k");
  assert.equal(init.headers["Idempotency-Key"], "idem-1");
  assert.deepEqual(JSON.parse(init.body), event);
});

test("client errors are not retried and carry the detail", async () => {
  const f = fakeFetch([{ status: 422, body: { detail: "bad event" } }]);
  const vl = new Verdictlog({ apiKey: "k", baseUrl: "http://ledger", fetch: f.impl, retries: 3 });
  await assert.rejects(vl.report("s"), (e) => e instanceof VerdictlogError && e.status === 422 && e.detail === "bad event");
  assert.equal(f.calls.length, 1);
});

test("server errors are retried, then succeed", async () => {
  const f = fakeFetch([{ status: 503, body: "busy" }, { status: 200, body: { keys: [{ key_id: "a", public_key: "b" }] } }]);
  const vl = new Verdictlog({ apiKey: "k", baseUrl: "http://ledger", fetch: f.impl, retries: 1 });
  assert.deepEqual(await vl.publicKeys(), { a: "b" });
  assert.equal(f.calls.length, 2);
});

test("records follows pages", async () => {
  const f = fakeFetch([
    { status: 200, body: { records: [1, 2], next_after: 2 } },
    { status: 200, body: { records: [3], next_after: null } },
  ]);
  const vl = new Verdictlog({ apiKey: "k", baseUrl: "http://ledger", fetch: f.impl, retries: 0 });
  assert.deepEqual(await vl.records("s"), [1, 2, 3]);
  assert.match(f.calls[1].url, /after=2&limit=1000$/);
});
