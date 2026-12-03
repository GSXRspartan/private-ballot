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
