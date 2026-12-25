// Serves Signet from your own domain: your.domain/signet/* to signetsentry.com/*.
// The route is your.domain/signet/*, added to this Worker after it is deployed (README).

const UPSTREAM = "https://signetsentry.com";
const PREFIX = "/signet";

// The paths the Signet tag uses. Anything else under /signet/ is answered 404 and never forwarded.
const PATHS = new Set([
  "/v1/tag.js",
  "/v1/tag-x.js",
  "/v1/tag-pk.js",
  "/v1/challenge",
  "/v1/challenge/t",
  "/v1/collect",
  "/v1/receipts",
  "/v1/forget",
  "/v1/results",
  "/v1/handover",
  "/v1/workflow.js",
]);

// The only request headers passed on. Your site's other headers and cookies stay with you.
const HEADERS = ["user-agent", "accept", "accept-language", "accept-encoding", "origin", "referer", "content-type", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "signature", "signature-input", "signature-agent"];

// Cloudflare's report on the visitor's connection (request.cf) goes with a visit, without the place it names.
const PLACE = new Set(["continent", "isEUCountry", "country", "region", "regionCode", "city", "postalCode", "metroCode", "latitude", "longitude", "timezone"]);

// The two Signet cookies.
const COOKIES = /(?<=^|;\s*)sg_f[pc]=[0-9a-f]+(?=;|$)/g;

// The report, signed with your secret: a visitor cannot send one of their own.
async function connection(cf, secret) {
  const facts = Object.entries(cf).filter(([name, value]) => !PLACE.has(name) && typeof value !== "object");
  const report = encodeURIComponent(JSON.stringify(Object.fromEntries(facts)));
  const bytes = (text) => new TextEncoder().encode(text);
  const key = await crypto.subtle.importKey("raw", bytes(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return report + "." + btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes(report)))));
}

const plain = (status, text) => new Response(text, { status, headers: { "content-type": "text/plain", "cache-control": "no-store" } });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.startsWith(PREFIX + "/") ? url.pathname.slice(PREFIX.length) : "";
    if (!PATHS.has(path)) return plain(404, "Not found");
    if (!env.SIGNET_PROXY_SECRET) return plain(503, "Not configured");

    const headers = new Headers();
    for (const name of HEADERS) {
      const value = request.headers.get(name);
      if (value) headers.set(name, value);
    }
    const cookies = (request.headers.get("cookie") || "").match(COOKIES);
    if (cookies) headers.set("cookie", cookies.join("; "));
    headers.set("x-signet-proxy-secret", env.SIGNET_PROXY_SECRET);
    headers.set("x-signet-client-ip", request.headers.get("cf-connecting-ip") || "");
    headers.set("x-forwarded-host", url.host);
    if (path.endsWith("/collect") && request.cf) headers.set("x-signet-client-connection", await connection(request.cf, env.SIGNET_PROXY_SECRET));

    try {
      const answer = await fetch(UPSTREAM + path + url.search, { method: request.method, headers, body: request.body, redirect: "manual" });
      const response = new Response(answer.body, answer);
      // Signet's rule for its own host. Passed on, it would hold your whole host to HTTPS for a year.
      response.headers.delete("strict-transport-security");
      return response;
    } catch {
      return plain(502, "Bad gateway");
    }
  },
};
