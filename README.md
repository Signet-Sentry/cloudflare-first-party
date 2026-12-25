# Signet first-party Worker

A Cloudflare Worker that serves [Signet](https://signetsentry.com) from your own domain, so the tag loads from
`yourdomain.com/signet/` and Signet's cookies are set on your site. It runs in your Cloudflare account; Signet never needs access to it.

## Set it up

1. In the Signet dashboard, under Products, Devices, First-party mode, turn it on and copy the proxy secret. It is shown once.
2. Deploy this Worker with the **Deploy to Cloudflare** button on that screen, or from this folder:

   ```bash
   npm install
   npx wrangler secret put SIGNET_PROXY_SECRET
   npm run deploy
   ```

   The button asks for `SIGNET_PROXY_SECRET`. Keep it a secret: never put it in `wrangler.jsonc`, a variable or your repository.
3. **Add the route. The Worker receives nothing until you do, and the button cannot do it for you.** In the Cloudflare dashboard: Workers
   & Pages, this Worker, Settings, Domains & Routes, Add, Route. Pick your zone and enter `yourdomain.com/signet/*`. The domain's DNS
   record must be proxied through Cloudflare. If your site also answers on `www.yourdomain.com`, add a route for that host too.
4. Load the tag from your domain:

   ```html
   <script async src="/signet/v1/tag.js" data-site-key="pk_live_..."></script>
   ```

5. Open a page of your site, then press **Check** on the First-party mode screen.

## What it sends

Requests to the paths listed at the top of `worker.js`, with a short list of browser headers, the two Signet cookies (`sg_fp`,
`sg_fc`), your proxy secret, the visitor's address and your host name. The headers include the three that name AI agents that sign their requests
(`Signature`, `Signature-Input`, `Signature-Agent`). With `/v1/collect` it also sends what Cloudflare reports about the visitor's
connection, without the place it names, signed with your secret (`X-Signet-Client-Connection`). Every other path under `/signet/` is
answered 404. Your site's other cookies and headers are not sent.

The answer comes back as Signet gave it, without `Strict-Transport-Security`: that header is about Signet's own host, not yours.

If you replace the proxy secret in the dashboard, set the new one on the Worker: `npx wrangler secret put SIGNET_PROXY_SECRET`.

## Test

```bash
npm test
```
