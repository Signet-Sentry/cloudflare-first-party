// Serves Signet from your own domain: your.domain/signet/* to signetsentry.com/*.
// The route is your.domain/signet/*, added to this Worker after it is deployed (README).
// With SIGNET_SITE_KEY set, any other route you add, such as your.domain/signup*, is guarded: who Signet refuses never reaches your site.

const UPSTREAM = "https://signetsentry.com";
const PREFIX = "/signet";
const CHECK = "https://signetsentry.com/v1/precheck";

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

// What Signet is told of a request: the listed headers, your secret, the visitor's address and your host.
function told(request, url, env) {
  const headers = new Headers();
  for (const name of HEADERS) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  headers.set("x-signet-proxy-secret", env.SIGNET_PROXY_SECRET);
  headers.set("x-signet-client-ip", request.headers.get("cf-connecting-ip") || "");
  headers.set("x-forwarded-host", url.host);
  return headers;
}

// Asks Signet about the connection before the page loads. Only a clear refusal stops a request: with no answer in half a second, it goes on.
async function guard(request, url, env) {
  try {
    const headers = told(request, url, env);
    headers.set("x-signet-site-key", env.SIGNET_SITE_KEY);
    headers.delete("referer");   // the page before is no business of this check
    const answer = await fetch(CHECK, { headers, signal: AbortSignal.timeout(500) });
    const said = await answer.json();
    if (said.next_step === "deny_early" || said.error === "request_not_allowed") return plain(403, "Access denied");
  } catch { /* your site stays up when Signet does not answer */ }
  return fetch(request);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const own = url.pathname.startsWith(PREFIX + "/"), path = own ? url.pathname.slice(PREFIX.length) : "";
    if (!own && env.SIGNET_SITE_KEY && env.SIGNET_PROXY_SECRET) return guard(request, url, env);
    if (!PATHS.has(path)) return plain(404, "Not found");
    if (!env.SIGNET_PROXY_SECRET) return plain(503, "Not configured");

    const headers = told(request, url, env);
    const cookies = (request.headers.get("cookie") || "").match(COOKIES);
    if (cookies) headers.set("cookie", cookies.join("; "));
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
