/**
 * Private Ballot staging edge - pure header helpers.
 *
 * Plain ESM (no TypeScript) so Node's built-in test runner can exercise
 * the exact code the Worker ships. Header policy is defense in depth;
 * the backend remains authoritative.
 *
 *  - Client-supplied origin/admin credential headers are ALWAYS stripped
 *    before proxying (the browser must never be able to claim them).
 *  - The Worker-side origin token is injected from Worker config only.
 *  - The organizer capability header is forwarded untouched: it is an
 *    election-scoped browser credential, not a server trust anchor.
 */

export const ORIGIN_TOKEN_HEADER = "x-private-ballot-origin";
export const ADMIN_TOKEN_HEADER = "x-admin-token";
export const ORGANIZER_TOKEN_HEADER = "x-private-ballot-organizer";
/** Opaque per-client rate-limit id injected by the Worker (never a raw IP). */
export const CLIENT_BUCKET_HEADER = "x-private-ballot-client";

/** Client-address headers that must never reach the origin. */
const CLIENT_ADDRESS_HEADERS = [
  "cf-connecting-ip",
  "cf-connecting-ipv6",
  "true-client-ip",
  "x-forwarded-for",
  "x-real-ip",
  "forwarded",
];

/**
 * Normalizes a Cloudflare-observed client address into a bucket subject:
 * IPv4 as-is, IPv4-mapped IPv6 as IPv4, other IPv6 collapsed to its /64 so one
 * subscriber cannot mint unlimited buckets by rotating interface ids.
 * Returns null for anything unparseable (caller then falls back to the
 * backend's election-wide limit, which is never unlimited).
 */
export function normalizeClientAddress(raw) {
  if (typeof raw !== "string") return null;
  const ip = raw.trim().toLowerCase();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
    return ip.split(".").every((o) => Number(o) <= 255) ? `v4:${ip}` : null;
  }
  if (!/^[0-9a-f:.]+$/.test(ip) || !ip.includes(":")) return null;
  const mapped = /^(?:0{0,4}:){2,5}ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(ip);
  if (mapped) return normalizeClientAddress(mapped[1]);
  if (ip.includes(".") || (ip.match(/::/g) ?? []).length > 1) return null;
  let groups;
  if (ip.includes("::")) {
    const [head, tail] = ip.split("::");
    const h = head === "" ? [] : head.split(":");
    const t = tail === "" ? [] : tail.split(":");
    if (h.length + t.length > 7) return null;
    groups = [...h, ...Array(8 - h.length - t.length).fill("0"), ...t];
  } else {
    groups = ip.split(":");
  }
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  // IPv4-mapped written in hex (::ffff:cb00:7107) is the same host as the
  // dotted form; without this every such address would share the ::/64 bucket.
  if (groups.slice(0, 5).every((g) => Number.parseInt(g, 16) === 0) && Number.parseInt(groups[5], 16) === 0xffff) {
    const hi = Number.parseInt(groups[6], 16);
    const lo = Number.parseInt(groups[7], 16);
    return `v4:${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  }
  return `v6:${groups.slice(0, 4).map((g) => g.padStart(4, "0")).join(":")}`;
}

/**
 * Keyed, domain-separated hash of the client address: 32 lowercase hex chars
 * (128 bits) of HMAC-SHA256 under a key derived from the origin token.
 *
 * This is a PSEUDONYM for rate limiting. It is NOT anonymous and NOT unlinkable:
 *  - The origin holds the same ORIGIN_TOKEN, hence the same key. Anyone with the
 *    token can recompute the id for any address, and the IPv4 space is only
 *    2^32 addresses, so an observed id can be inverted offline by exhaustive
 *    search (a /24 in milliseconds). IPv6 /64 prefixes are structured and also
 *    searchable in practice. Only parties WITHOUT the token are kept out.
 *  - The id is stable: the same client gets the same id in every election and
 *    across requests, so it links that client's requests wherever it is seen.
 *  - Clients behind one address (NAT, campus, mobile carrier) share one id and
 *    therefore one rate-limit bucket per route class.
 * The backend keeps it in memory only (never logged or persisted). Rotating
 * ORIGIN_TOKEN changes every id. Returns null when no origin token is
 * configured or the address is unusable.
 */
export async function clientBucketId(rawAddress, originToken) {
  if (!originToken) return null;
  const subject = normalizeClientAddress(rawAddress);
  if (!subject) return null;
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.digest(
    "SHA-256",
    enc.encode(`private-ballot/client-bucket/v1\u0000${originToken}`),
  );
  const key = await crypto.subtle.importKey("raw", keyMaterial, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(subject)));
  return Array.from(mac.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Global admin plane paths are blocked at the edge, before the backend.
 *
 * The raw request path is normalized (percent-decoded, repeated slashes
 * collapsed) before matching so encoded or multi-slash variants of the
 * admin plane cannot slip past the edge block. Paths with malformed
 * percent-encoding fail closed: they are blocked rather than proxied. */
export function isAdminPath(pathname) {
  let normalized;
  try {
    normalized = decodeURIComponent(pathname);
  } catch {
    return true;
  }
  normalized = normalized.replace(/\/{2,}/g, "/");
  return normalized === "/api/v1/admin" || normalized.startsWith("/api/v1/admin/");
}

/**
 * Build upstream request headers for the staging backend: strip any
 * client-supplied origin/admin credential headers, then inject the
 * Worker-configured origin token (if one is configured).
 */
export function buildUpstreamHeaders(requestHeaders, originToken) {
  const headers = new Headers(requestHeaders);
  headers.delete(ORIGIN_TOKEN_HEADER);
  headers.delete(ADMIN_TOKEN_HEADER);
  headers.delete(CLIENT_BUCKET_HEADER);
  for (const name of CLIENT_ADDRESS_HEADERS) headers.delete(name);
  if (originToken) {
    headers.set(ORIGIN_TOKEN_HEADER, originToken);
  }
  return headers;
}
