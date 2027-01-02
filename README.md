# JK ShortLink

A standalone Cloudflare Workers + D1 project. Direct short links, account login, custom aliases, country analytics, API keys, owner moderation, and abuse reporting. Owner-only AdMaven sponsored links are available when configured. No JK payout ledger or simulated earnings.

## Free deployment from your phone

1. Cloudflare dashboard → Workers & Pages → Create application → Import a repository. Choose **sunil143786/jk-shortlink** and the **main** branch.
2. Use Workers (not a static-only Pages site). Worker name: `jk-shortlink`. Root directory: repository root. Build command: leave empty. Deploy command: `npx wrangler deploy`. The pinned major Wrangler 4, minimum 4.45, supports automatic D1 provisioning from the database name in wrangler.jsonc. Stay on the Free plan; do not add paid resources.
3. Once the deployment succeeds, open the worker's **Settings → Variables and Secrets**. Add two **Secret** variables, not plain variables:
   - `OWNER_PASSWORD`: your own unique high-entropy password, at least 16 characters.
   - `APP_SECRET`: a separate random value of at least 32 characters. Use a password manager generator (choose 48+ characters). Never share either secret in chat, commit it, or paste it into screenshots.
4. Check **Bindings**: D1 `DB` must point to `jk-shortlink-db`. If automatic provisioning fails, create a free D1 database named `jk-shortlink-db` and bind it as `DB` to the Worker. Database schema is created on the first configured request. Alternatively run the statements in `migrations/0001_initial.sql` once in the D1 console.
5. Open the displayed workers.dev URL. Login with username `mrjk` and your OWNER_PASSWORD. Visit **Owner**. Public signup starts closed; review the abuse controls first, then use the registration switch if you are ready to moderate public links.
6. Create one legitimate test link from your dashboard, open it in a separate browser, check Analytics, and disable the test link. Check /health for configuration status.

If the UI asks you to pay, stop rather than upgrading. Free plans have request, CPU and D1 quotas; when quotas are exceeded, requests may fail until quotas reset. The project does not automatically upgrade your plan.

## Local development

Node 22+:
```sh
npm install
npm test
```
For a local Workers test, create `.dev.vars` locally with OWNER_PASSWORD and APP_SECRET set to unique test-only values, then `npm run dev`. Do not commit secrets. The automated tests use an in-memory SQLite D1 adapter; they do not substitute for checking a real Cloudflare deployment and its CPU quotas.

## API

Generate a key in the logged-in API page. Store it only on your server. POST to `/api/v1/shorten` with header `Authorization: Bearer <your-key>` and JSON `{"url":"https://example.com","mode":"direct"}`. Optional `alias`. The response contains slug, url and destination. Revoking/rotating the key invalidates the old key. No query-string API tokens.

## Operating notes

- The direct redirect uses /s/alias. Visits are aggregate counts, not unique humans or verified ad impressions.
- The owner password lives in Cloudflare secrets. Public owner-name signup is reserved. The owner can suspend accounts or block links (users cannot restore owner-blocked links).
- Signup, login, link creation and abuse reports are rate limited. All POST browser actions require same origin; logged-in actions require a session CSRF token. Session and API key secrets are hashed at rest.
- A daily scheduled task cleans expired sessions and rate-limit entries. A production operator should monitor quotas, reports and abuse. Add stronger bot protection, account recovery, email verification and an external security review before broad public promotion.
- A country aggregate is based on Cloudflare request metadata. We deliberately do not retain raw visitor IPs in the database. No QR generator, password-protected URLs, referral rewards, withdrawal processor or ad payout ledger in this starter release.
- Do not monetize or send users to unauthorized media or other illegal destinations. Ad monetization needs a suitable provider, policy-compliant landing pages and settlement reconciliation before implementation.

## Timed verification links

Choose **Verification link** from the dashboard or send `"mode":"verification"` to the existing authenticated shortening API. Direct links are still the default and old links are unchanged. Timed links render a mobile-friendly browser page, wait 10 seconds, then allow the visitor to continue to the original destination. The server enforces the wait using a one-time, short-lived token. The timed wait is not proof of a human visitor or a completed advertising view. Any downstream access grant must be checked by the destination application.

Adsterra scripts are removed and the old ad routes return 410. Google Ad Manager approval and actual permitted ad unit configuration are outstanding. No ad traffic, earnings, rewards, or withdrawals are simulated. Owner statistics show real timed-link counts and completed waits only.


## Google Search

The signed-out homepage includes JK Shortlink branding, a canonical URL, metadata and WebSite structured data. Add the actual public HTTPS origin as `PUBLIC_BASE_URL` only if one preferred hostname is chosen and confirmed live; otherwise each hostname uses its own origin. In Google Search Console verify ownership, submit `/sitemap.xml` and inspect the public root. Private links and dashboards are not included. Search indexing is separate from advertising approval and ranking is not guaranteed.

## AdMaven sponsored links

Set the runtime Worker secret `ADMAVEN_API_KEY` in Cloudflare. Never commit the key or paste it into client-side code. Owners can select AdMaven and confirm rights to monetize the destination. The API supports `mode: monetized` and `rights_confirmed: true` for owner API keys only. The server calls the official content locker endpoint, stores the returned HTTPS locker URL in an additive D1 table, and displays a clearly labeled external sponsored-link page. Existing direct and timed links are unchanged. No public member monetization is enabled; avoid artificial traffic, prohibited destinations and unapproved incentives. Actual revenue and payment eligibility must be checked in AdMaven; no JK payouts are credited. Disabling a JK link blocks access through JK, but any separately shared provider link must be managed in AdMaven. Live API behavior and account approval require a real owner-created test link.

Deployment compatibility: the owner confirmed that the previously created encrypted runtime binding named `Secret` contains the AdMaven key. `ADMAVEN_USE_LEGACY_SECRET=true` allows that specific binding as a fallback; `ADMAVEN_API_KEY` always takes precedence. Never enable this fallback on deployments where `Secret` is not confirmed to be the AdMaven token. No key material is exposed.
