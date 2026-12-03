// AUDIT-04 edge half: per-client rate-limit pseudonym. Raw addresses never
// reach the origin; client-supplied copies of the id header are always replaced.
import test from "node:test";
import assert from "node:assert/strict";
import {
  CLIENT_BUCKET_HEADER,
  buildUpstreamHeaders,
  clientBucketId,
  normalizeClientAddress,
} from "../src-edge/headers.mjs";

test("normalizeClientAddress groups IPv6 by /64, maps IPv4-in-IPv6, rejects junk", () => {
  assert.equal(normalizeClientAddress("203.0.113.7"), "v4:203.0.113.7");
  assert.equal(normalizeClientAddress("::ffff:203.0.113.7"), "v4:203.0.113.7");
  const a = normalizeClientAddress("2001:db8:1:2:aaaa:bbbb:cccc:dddd");
  const b = normalizeClientAddress("2001:DB8:1:2::1");
  assert.equal(a, b, "same /64 shares a bucket subject");
  assert.notEqual(a, normalizeClientAddress("2001:db8:1:3::1"));
  for (const bad of [null, undefined, "", "999.1.1.1", "1.2.3", "not-an-ip", "1::2::3", "gggg::1", "1:2:3:4:5:6:7:8:9"]) {
    assert.equal(normalizeClientAddress(bad), null, String(bad));
  }
});

test("clientBucketId is a stable keyed 128-bit hex pseudonym", async () => {
  const id = await clientBucketId("203.0.113.7", "edge-secret");
  assert.match(id, /^[0-9a-f]{32}$/);
  assert.equal(id, await clientBucketId("203.0.113.7", "edge-secret"));
  assert.notEqual(id, await clientBucketId("203.0.113.8", "edge-secret"));
  assert.notEqual(id, await clientBucketId("203.0.113.7", "other-secret"), "keyed by the origin token");
  assert.ok(!id.includes("203"), "no raw address material");
  assert.equal(await clientBucketId("203.0.113.7", undefined), null, "no token configured -> no pseudonym");
  assert.equal(await clientBucketId("garbage", "edge-secret"), null);
});

test("upstream headers drop every client-supplied address header and any forged bucket id", () => {
  const incoming = new Headers({
    [CLIENT_BUCKET_HEADER]: "0".repeat(32),
    "cf-connecting-ip": "203.0.113.7",
    "x-forwarded-for": "198.51.100.9",
    "x-real-ip": "198.51.100.9",
    "true-client-ip": "198.51.100.9",
    forwarded: "for=198.51.100.9",
    accept: "application/json",
  });
  const out = buildUpstreamHeaders(incoming, "edge-secret");
  for (const name of [CLIENT_BUCKET_HEADER, "cf-connecting-ip", "x-forwarded-for", "x-real-ip", "true-client-ip", "forwarded"]) {
    assert.equal(out.get(name), null, name);
  }
  assert.equal(out.get("accept"), "application/json");
});
