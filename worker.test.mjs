import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import worker from "./worker.js";

test("forwards the listed paths with the two Signet cookies, the secret and the visitor's address, and nothing else", async () => {
  const sent = [];
  let down = false;
  globalThis.fetch = async (url, init) => {
    if (down) throw new Error("unreachable: " + init.headers.get("x-signet-proxy-secret"));
    sent.push({ url, init });
    return new Response("ok");
  };
  const env = { SIGNET_PROXY_SECRET: "sps_test" };
  const ask = (path, headers = {}) => worker.fetch(new Request("https://shop.example" + path, { headers }), env);

  await ask("/signet/v1/tag.js?k=pk_test", {
    "cookie": "session=private; sg_fp=0123abcd; my_sg_fp=ff; sg_fc=4567ef; sg_fpx=1",
    "authorization": "Bearer private",
    "user-agent": "UA",
    "cf-connecting-ip": "198.51.100.7",
    "x-signet-client-ip": "203.0.113.1",
  });
  assert.equal(sent[0].url, "https://signetsentry.com/v1/tag.js?k=pk_test");
  assert.deepEqual(Object.fromEntries(sent[0].init.headers), {
    "cookie": "sg_fp=0123abcd; sg_fc=4567ef",
    "user-agent": "UA",
    "x-forwarded-host": "shop.example",
    "x-signet-client-ip": "198.51.100.7",
    "x-signet-proxy-secret": "sps_test",
  });

  for (const path of ["/signet/v1/first-party", "/signet/v1/tag.js/x", "/signet", "/v1/collect", "/signetv1/collect"])
    assert.equal((await ask(path)).status, 404, path);
  assert.equal(sent.length, 1);

  down = true;
  for (const res of [await ask("/signet/v1/collect"), await ask("/signet/nothing"), await worker.fetch(new Request("https://shop.example/signet/v1/collect"), {})]) {
    assert.ok(res.status >= 400);
    assert.doesNotMatch(await res.text() + JSON.stringify([...res.headers]), /sps_/);
  }
});

test("guards the other routes once it has a site key: a clear refusal stops there, anything else reaches the site untouched", async () => {
  let said = { next_step: "collect" };
  const sent = [];
  globalThis.fetch = async (to, init) => {
    sent.push({ to, init });
    if (to instanceof Request) return new Response("the shop's page");
    if (said instanceof Error) throw said;
    return Response.json(said);
  };
  const env = { SIGNET_PROXY_SECRET: "sps_test", SIGNET_SITE_KEY: "pk_test" };
  const ask = (env) => worker.fetch(new Request("https://shop.example/signup?email=a@b.example", { method: "POST", body: "x", headers: { cookie: "session=private; sg_fp=0a", "cf-connecting-ip": "198.51.100.7" } }), env);
  assert.equal(await (await ask(env)).text(), "the shop's page");
  assert.equal(sent[0].to, "https://signetsentry.com/v1/precheck");
  assert.deepEqual(Object.fromEntries(sent[0].init.headers), { "content-type": "text/plain;charset=UTF-8", "x-forwarded-host": "shop.example", "x-signet-client-ip": "198.51.100.7", "x-signet-proxy-secret": "sps_test", "x-signet-site-key": "pk_test" });
  assert.equal(sent[1].to.headers.get("cookie"), "session=private; sg_fp=0a");
  for (const no of [{ next_step: "deny_early" }, { error: "request_not_allowed" }]) { said = no; assert.equal((await ask(env)).status, 403); }
  assert.equal(sent.length, 4);
  for (const unsure of [{ error: "origin_not_allowed" }, { error: "rate_limited" }, new Error("down")]) { said = unsure; assert.equal((await ask(env)).status, 200); }
  assert.equal((await ask({ SIGNET_PROXY_SECRET: "sps_test" })).status, 404);
});

test("sends Cloudflare's report on the connection with a collect, without the place and signed with the secret, and never a visitor's own", async () => {
  const sent = [];
  globalThis.fetch = async (url, init) => { sent.push(init.headers.get("x-signet-client-connection")); return new Response("{}"); };
  const cf = { httpProtocol: "HTTP/3", tlsVersion: "TLSv1.3", colo: "CDG", asn: 64500, asOrganization: "Caf\u00e9 \u7f51", city: "Paris", latitude: "48.85", postalCode: "75001", tlsClientAuth: { certSubjectDN: "CN=private" } };
  const report = async (path, cf) => {
    const request = new Request("https://shop.example/signet" + path, { method: "POST", headers: { "x-signet-client-connection": "forged" } });
    await worker.fetch(Object.assign(request, { cf }), { SIGNET_PROXY_SECRET: "sps_test" });
    return sent.at(-1);
  };
  const [, said, signature] = (await report("/v1/collect", cf)).match(/^(.+)\.([^.]+)$/);
  assert.deepEqual(JSON.parse(decodeURIComponent(said)), { httpProtocol: "HTTP/3", tlsVersion: "TLSv1.3", colo: "CDG", asn: 64500, asOrganization: "Caf\u00e9 \u7f51" });
  assert.equal(signature, createHmac("sha256", "sps_test").update(said).digest("base64"));
  assert.equal(await report("/v1/collect", undefined), null);
  assert.equal(await report("/v1/receipts", cf), null);
});

test("passes a post, an agent's signature and Set-Cookie through, drops Signet's HSTS, and matches paths as they are written", async () => {
  const sent = [];
  globalThis.fetch = async (url, init) => {
    sent.push({ url, headers: init.headers, method: init.method, body: await new Response(init.body).text() });
    return new Response("{}", { status: 201, headers: [["set-cookie", "sg_fp=01; HttpOnly"], ["set-cookie", "sg_fc=02; HttpOnly"], ["strict-transport-security", "max-age=31536000"], ["cache-control", "no-store"]] });
  };
  const ask = (path, init) => worker.fetch(new Request("https://shop.example" + path, init), { SIGNET_PROXY_SECRET: "sps_test" });

  const signature = { "signature": "sig1=:AA==:", "signature-input": 'sig1=("@authority")', "signature-agent": '"https://agent.example"' };
  const res = await ask("/signet/v1/collect?a=%2F", { method: "POST", body: '{"v":2}', headers: signature });
  assert.deepEqual([sent[0].url, sent[0].method, sent[0].body], ["https://signetsentry.com/v1/collect?a=%2F", "POST", '{"v":2}']);
  for (const [name, value] of Object.entries(signature)) assert.equal(sent[0].headers.get(name), value);
  assert.deepEqual([res.status, await res.text(), res.headers.get("cache-control")], [201, "{}", "no-store"]);
  assert.deepEqual(res.headers.getSetCookie(), ["sg_fp=01; HttpOnly", "sg_fc=02; HttpOnly"]);
  assert.equal(res.headers.get("strict-transport-security"), null);

  for (const path of ["/signet//v1/collect", "//signet/v1/collect", "/signet/v1//collect", "/signet/v1%2Fcollect", "/signet/v1/%63ollect", "/signet/%2e%2e/v1/collect", "/signet/v1/collect/"])
    assert.equal((await ask(path)).status, 404, path);
  assert.equal(sent.length, 1);
});
