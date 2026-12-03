// Independent review (386c844): hex-form IPv4-mapped IPv6 must map to the same
// bucket subject as the dotted form instead of collapsing into the ::/64 bucket.
import test from "node:test";
import assert from "node:assert/strict";
import { normalizeClientAddress } from "../src-edge/headers.mjs";

test("hex IPv4-mapped IPv6 equals the dotted IPv4 subject", () => {
  assert.equal(normalizeClientAddress("::ffff:cb00:7107"), "v4:203.0.113.7");
  assert.equal(normalizeClientAddress("0:0:0:0:0:ffff:cb00:7107"), "v4:203.0.113.7");
  assert.equal(normalizeClientAddress("::FFFF:CB00:7107"), normalizeClientAddress("203.0.113.7"));
});

test("hex-mapped addresses of different hosts do not share a bucket", () => {
  assert.notEqual(normalizeClientAddress("::ffff:cb00:7107"), normalizeClientAddress("::ffff:cb00:7108"));
});

test("::1, :: and ordinary IPv6 are unaffected", () => {
  assert.equal(normalizeClientAddress("::1"), "v6:0000:0000:0000:0000");
  assert.equal(normalizeClientAddress("::"), "v6:0000:0000:0000:0000");
  assert.equal(normalizeClientAddress("2001:db8:1:2::1"), "v6:2001:0db8:0001:0002");
});

// R3: the pseudonym is a pseudonym, not anonymity. These assertions pin the
// documented limitations so the comments in headers.mjs cannot silently rot.
import { clientBucketId } from "../src-edge/headers.mjs";

test("pseudonym is stable and independent of any election", async () => {
  // No election input exists, so the same client is linkable across elections.
  const a = await clientBucketId("198.51.100.77", "token");
  const b = await clientBucketId("198.51.100.77", "token");
  assert.equal(a, b);
});

test("a holder of the token can invert an IPv4 pseudonym by search", async () => {
  const target = await clientBucketId("198.51.100.77", "token");
  let found = null;
  for (let d = 0; d < 256 && found === null; d++) {
    if ((await clientBucketId(`198.51.100.${d}`, "token")) === target) found = d;
  }
  assert.equal(found, 77);
});

test("clients behind one address share one pseudonym", async () => {
  // Same address, different clients: indistinguishable by construction.
  assert.equal(await clientBucketId("203.0.113.9", "token"), await clientBucketId("203.0.113.9", "token"));
  // /64 grouping: two hosts of one IPv6 subscriber also share it.
  assert.equal(await clientBucketId("2001:db8:5:6::1", "token"), await clientBucketId("2001:db8:5:6:aaaa::2", "token"));
});
