# 23Pass™ Starter Examples

Official standalone starter applications for **[23Pass™](https://23pass.com.au)** — Sovereign Australian Identity Verification Sessions, **Site Guard** (Route Guard Middleware & Action Guard), Zero-Code Reverse Proxy Sidecar, and Passwordless OIDC + PKCE Login.

Every starter in this repository is self-contained, installs the published public packages (`@23pass/node`, `@23pass/js`, `@23pass/authd` / `ghcr.io/23step/23pass-authd:latest`), contains **zero secrets or internal infrastructure URLs**, and includes automated tests.

## Examples

| Starter | Integration Track | Live Hosted Demo | Key Packages |
| --- | --- | --- | --- |
| [`identity-verification-sessions`](./identity-verification-sessions) | Programmable **23Pass Identity** Verification Sessions (`createIdentitySession`, `getIdentitySession`, `redactIdentitySession`) + signed `X-23Pass-Signature` (`HMAC-SHA256`) webhooks | [23pass.com.au/identity](https://23pass.com.au/identity) | `@23pass/node`, `@23pass/js`, `hono` |
| [`hono-route-guard-and-widget`](./hono-route-guard-and-widget) | **Site Guard:** Drop-in Route Guard middleware + Action Guard (`/sdk.js` + atomic `verifyPass23Token()`) | [demo.23pass.com.au](https://demo.23pass.com.au) | `@23pass/node`, `hono` |
| [`cloudflare-worker-proxy`](./cloudflare-worker-proxy) | Zero-SDK Cloudflare Worker edge proxy (`createCloudflareWorkerHandler`) with `request.cf` geo + origin lock | [demo-cloudflare.23pass.com.au](https://demo-cloudflare.23pass.com.au) | `@23pass/node` |
| [`nginx-authd-sidecar`](./nginx-authd-sidecar) | Zero-code NGINX `auth_request` + `23pass-authd` sidecar protecting an unmodified upstream app (Docker Compose) | [demo-authd.23pass.com.au](https://demo-authd.23pass.com.au) | `ghcr.io/23step/23pass-authd`, `nginx` |
| [`oidc-login-pkce`](./oidc-login-pkce) | Passwordless "Continue with 23Pass™" OIDC Authorization Code + PKCE `S256`, RS256 JWKS verification, `/oidc/userinfo`, and step-up tiers | [demo-login.23pass.com.au](https://demo-login.23pass.com.au) · [playground-oidc.23pass.com.au](https://playground-oidc.23pass.com.au) | `@23pass/node`, `hono` |
| [`enterprise-sso-3fa`](./enterprise-sso-3fa) | Enterprise workforce SSO & step-up OIDC 3FA (Lite / Standard / Strong / 4FA Hardware Key) + Entra ID EAM / Okta / Auth0 / Keycloak setup | [demo-enterprise-sso.23pass.com.au](https://demo-enterprise-sso.23pass.com.au) | `@23pass/node`, `hono` |

## Prerequisites

- **Node.js `>= 22`** (for the TypeScript starters)
- **Docker Compose** (only for [`nginx-authd-sidecar`](./nginx-authd-sidecar))
- A free 23Pass site or OIDC client from **[app.23pass.com.au](https://app.23pass.com.au)**

## Quick Start

Pick any starter directory, copy its `.env.example` (or `wrangler.example.jsonc`), install dependencies, and start the dev server:

```bash
cd hono-route-guard-and-widget
cp .env.example .env
npm install
npm run dev
```

Each starter includes unit tests you can run without live credentials:

```bash
npm test
```

## Related Repositories & Docs

- **Documentation:** [23pass.com.au/docs](https://23pass.com.au/docs)
- **Node.js / Edge SDK:** [23Step/23pass-node](https://github.com/23Step/23pass-node) (`npm i @23pass/node`)
- **Browser SDK:** [23Step/23pass-js](https://github.com/23Step/23pass-js)
- **Reverse Proxy Sidecar:** [23Step/23pass-authd](https://github.com/23Step/23pass-authd) (`ghcr.io/23step/23pass-authd:latest`)
- **Python SDK (ASGI / WSGI):** [23Step/23pass-python](https://github.com/23Step/23pass-python)
- **WordPress / WooCommerce Plugin:** [23Step/23pass-wordpress](https://github.com/23Step/23pass-wordpress)
- **AI Agent MCP Plugins & Skills:** [23Step/23pass-plugins](https://github.com/23Step/23pass-plugins)

## License

[MIT](./LICENSE)
