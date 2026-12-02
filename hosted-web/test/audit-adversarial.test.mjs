// Independent adversarial audit tests (December 2026).
//
// These exercise the shipped Worker, the Universe connector, and the fee
// preflight policy with hostile inputs. They complement (not replace) the
// existing source-string assertions: the connector tests below actually EXECUTE
// public/tari-connector.js against forged messages.
import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";

import worker from "../src-edge/worker.ts";
import { buildUpstreamHeaders, isAdminPath } from "../src-edge/headers.mjs";
import {
  ANCHOR_MAX_FEE_UNITS,
  FEE_ESTIMATE_ALLOWANCE_UNITS,
  evaluateFeePreflight,
} from "../src/anchorSubmissionPolicy.ts";

const ORIGIN = "https://origin.example";

function envWith(overrides = {}) {
  return {
    ASSETS: {
      async fetch() {
        return new Response("<!doctype html>", { headers: { "content-type": "text/html" } });
      },
    },
    STAGING_ORIGIN: ORIGIN,
    ORIGIN_TOKEN: "edge-secret",
    ...overrides,
  };
}

async function withCapturedFetch(fn) {
  const saved = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (target, init) => {
    calls.push({ target: String(target), init });
    return new Response("{}", { status: 200, headers: { "content-type": "application/json", "set-cookie": "x=y" } });
  };
  try {
    await fn(calls);
  } finally {
    globalThis.fetch = saved;
  }
}

// ---------------------------------------------------------------- Worker edge

test("audit: encoded, doubled and malformed admin path variants are blocked at the edge", async () => {
  for (const path of [
    "/api/v1/admin",
    "/api/v1/%61dmin/elections/import",
    "/api/v1/%61%64%6d%69%6e",
    "//api//v1//admin//elections",
    "/api/v1/admin%2Felections%2Fimport",
    "/api/v1/admin%2f",
    "/api/v1/%E0%A4%A", // malformed escape: fail closed
  ]) {
    assert.equal(isAdminPath(path), true, path);
  }
  await withCapturedFetch(async (calls) => {
    const res = await worker.fetch(new Request("https://app.example/api/v1/%61dmin/elections/import", { method: "POST" }), envWith());
    assert.equal(res.status, 404);
    assert.equal(calls.length, 0, "blocked admin requests must never be proxied");
  });
});

test("audit: case-variant admin path is not edge-blocked but cannot reach an admin handler (documented)", () => {
  // The edge match is case-sensitive. This is acceptable only because the
  // public backend plane has no admin routes at all (backend test
  // audit_public_plane_ignores_encoded_admin_path_variants covers that side).
  assert.equal(isAdminPath("/API/v1/admin/elections/import"), false);
});

test("audit: crafted /api paths cannot redirect the proxy to another upstream host", async () => {
  await withCapturedFetch(async (calls) => {
    for (const path of [
      "/api//evil.example/x",
      "/api/@evil.example/x",
      "/api/%2F%2Fevil.example/x",
      "/api/v1/status?next=https://evil.example",
      "/api/..%2F..%2Fadmin",
    ]) {
      await worker.fetch(new Request(`https://app.example${path}`, { headers: { host: "evil.example" } }), envWith());
    }
    assert.equal(calls.length, 5);
    for (const call of calls) {
      assert.equal(new URL(call.target).origin, ORIGIN, call.target);
    }
  });
});

test("audit: spoofed origin/admin credentials in any letter case are replaced or stripped", () => {
  const incoming = new Headers();
  incoming.append("X-Private-Ballot-Origin", "forged-1");
  incoming.append("x-private-ballot-origin", "forged-2");
  incoming.append("X-ADMIN-TOKEN", "forged-admin");
  const out = buildUpstreamHeaders(incoming, "edge-secret");
  assert.equal(out.get("x-private-ballot-origin"), "edge-secret");
  assert.equal(out.get("x-admin-token"), null);
  const none = buildUpstreamHeaders(incoming, "");
  assert.equal(none.get("x-private-ballot-origin"), null, "empty configured token injects nothing and still strips");
});

test("audit: API responses are never cacheable and never frameable", async () => {
  await withCapturedFetch(async () => {
    const res = await worker.fetch(new Request("https://app.example/api/v1/elections/x/receipt/r"), envWith());
    assert.equal(res.headers.get("cache-control"), "private, no-store");
    assert.ok((res.headers.get("content-security-policy") ?? "").includes("frame-ancestors 'none'"));
    assert.equal(res.headers.get("cross-origin-embedder-policy"), null);
  });
});

test("audit: the chain indexer route is read-only and query-free", async () => {
  let forwarded = 0;
  const env = envWith({
    INDEXER_PROXY: {
      async fetch() {
        forwarded += 1;
        return new Response("{}", { status: 200 });
      },
    },
  });
  for (const [method, path] of [
    ["POST", "/chain/transactions"],
    ["PUT", "/chain/x"],
    ["GET", "/chain/x?admin=1"],
    ["GET", "/chainx"],
  ]) {
    const res = await worker.fetch(new Request(`https://app.example${path}`, { method }), env);
    assert.ok(res.status === 404 || res.status === 405 || (path === "/chainx" && res.status === 200), `${method} ${path} -> ${res.status}`);
  }
  assert.equal(forwarded, 0, "no mutating or query-bearing request may reach the indexer proxy");
});

// ------------------------------------------------------ Universe connector

const connectorSource = fs.readFileSync(new URL("../public/tari-connector.js", import.meta.url), "utf8");

function loadConnector({ embedded }) {
  const listeners = {};
  const posted = [];
  const parent = embedded ? { postMessage: (msg, target) => posted.push({ msg, target }) } : null;
  const win = {
    addEventListener(type, fn) {
      (listeners[type] = listeners[type] || []).push(fn);
    },
    dispatchEvent() {},
  };
  win.parent = embedded ? parent : win;
  // eslint-disable-next-line no-new-func
  new Function("window", "CustomEvent", "Event", connectorSource)(win, class { constructor(t, o) { this.type = t; this.detail = o?.detail; } }, class { constructor(t) { this.type = t; } });
  const deliver = (event) => (listeners.message || []).forEach((fn) => fn(event));
  return { win, parent, posted, deliver };
}

test("audit: connector ignores replies from a non-parent source or a lookalike origin", async () => {
  const { win, parent, posted, deliver } = loadConnector({ embedded: true });
  const pending = win.tari.request({ method: "tari_getNetwork" });
  assert.equal(posted.length, 1);
  const { id, protocol } = posted[0].msg;
  let settled = false;
  pending.then(() => (settled = true), () => (settled = true));

  const attackerFrame = {};
  deliver({ source: attackerFrame, origin: "https://universe.tari.mw", data: { protocol, id, result: "stagenet" } });
  deliver({ source: parent, origin: "https://universe.tari.mw.evil.example", data: { protocol, id, result: "stagenet" } });
  deliver({ source: parent, origin: "http://universe.tari.mw", data: { protocol, id, result: "stagenet" } });
  deliver({ source: parent, origin: "null", data: { protocol, id, result: "stagenet" } });
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(settled, false, "forged replies must not settle a pending wallet request");

  deliver({ source: parent, origin: "https://universe.tari.mw", data: { protocol, id, result: "mainnet" } });
  assert.equal(await pending, "mainnet");
});

test("audit: forged wallet events and prototype-named ids do not reach dApp handlers", async () => {
  const { win, parent, deliver } = loadConnector({ embedded: true });
  const seen = [];
  win.tari.on("accountsChanged", (d) => seen.push(d));
  deliver({ source: {}, origin: "https://universe.tari.mw", data: { protocol: "tari-dapp-bridge/1", event: "accountsChanged", data: ["attacker"] } });
  deliver({ source: parent, origin: "https://evil.example", data: { protocol: "tari-dapp-bridge/1", event: "accountsChanged", data: ["attacker"] } });
  assert.deepEqual(seen, []);
  // A reply naming an inherited property must not throw or resolve anything.
  for (const id of ["__proto__", "constructor", "toString"]) {
    deliver({ source: parent, origin: "https://universe.tari.mw", data: { protocol: "tari-dapp-bridge/1", id, result: 1 } });
  }
  deliver({ source: parent, origin: "https://universe.tari.mw", data: { protocol: "tari-dapp-bridge/1", event: "accountsChanged", data: ["real"] } });
  assert.deepEqual(seen, [["real"]]);
});

test("audit: a top-level (non-embedded) page never posts wallet requests anywhere", async () => {
  const { win, posted } = loadConnector({ embedded: false });
  await assert.rejects(win.tariUniverse.request({ method: "tari_signAndSubmitTransaction", params: {} }));
  assert.equal(posted.length, 0);
  assert.equal(win.tari, win.tariUniverse, "with no extension present the bridge publishes window.tari");
  assert.equal(win.tari.isEmbedded, false, "discovery must treat it as non-embedded");
});

// ------------------------------------------------------- Fee preflight cap

test("audit: fee cap boundary is exact (allowance included) and matches the live Universe evidence", () => {
  assert.equal(ANCHOR_MAX_FEE_UNITS, 5000);
  assert.equal(FEE_ESTIMATE_ALLOWANCE_UNITS, 12);
  const at = (fee) => evaluateFeePreflight({ kind: "estimated", requiredFeesMicrotari: fee });
  const live = at("3466");
  assert.deepEqual(live, { ok: true, requiredFeesMicrotari: "3466", recommendedMaxFeeMicrotari: "3478" });
  assert.equal(at("4988").ok, true, "4988 + 12 = 5000 is exactly the cap");
  assert.equal(at("4989").ok, false, "4989 + 12 exceeds the cap");
  assert.equal(at("5000").ok, false);
  assert.equal(at("99999999999999999999999999").ok, false, "bigint-sized estimate is compared exactly");
});

test("audit: malformed or hostile fee estimates fail closed", () => {
  for (const fee of ["1e3", "-1", "0x10", " 5", "05", "5 ", "4988.0", "", "NaN", 1.5, -1, Number.NaN, Number.POSITIVE_INFINITY, null, undefined, {}, [], 2 ** 60]) {
    const decision = evaluateFeePreflight({ kind: "estimated", requiredFeesMicrotari: fee });
    assert.equal(decision.ok, false, `fee ${String(fee)} must be rejected`);
  }
  assert.equal(evaluateFeePreflight({ kind: "unsupported", reason: "x" }).ok, false);
  assert.equal(evaluateFeePreflight({ kind: "estimated", requiredFeesMicrotari: "3466" }, 3477).ok, false, "a tighter cap below the allowance-adjusted fee blocks");
});
