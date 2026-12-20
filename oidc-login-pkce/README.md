# Passwordless "Continue with 23Pass™" (OIDC + PKCE `S256`) Starter

A minimal Hono starter showing a complete OpenID Connect Authorization Code + PKCE (`S256`) integration with **[23Pass™ Login](https://23pass.com.au/login)** using `@23pass/node`.

Live hosted counterparts:
- **[demo-login.23pass.com.au](https://demo-login.23pass.com.au)** (Edge Login Demo)
- **[playground-oidc.23pass.com.au](https://playground-oidc.23pass.com.au)** (Interactive OIDC Debugger)

## What It Demonstrates

1. **`POST /auth/start`** — generates PKCE `S256` (`codeVerifier` / `codeChallenge`), CSRF `state`, and `nonce` via `createPass23LoginRequest()`, seals them in an `AES-256-GCM` `HttpOnly` cookie, and redirects to `https://auth.23pass.com/oidc/authorize`.
2. **`GET /auth/callback`** — validates CSRF `state`, exchanges the authorization code + `codeVerifier` via `exchangePass23LoginCode()`, verifies the `RS256` `id_token` against `/.well-known/oidc-jwks.json`, calls `fetchPass23LoginUserInfo()`, and seals only the verified claims (never `access_token`) in the session cookie.
3. **Post-login step-up** — sign in fast on `lite` (1-Tap Passkey / SMS), then step up to `standard` (+AU Photo ID) or `strong` (3FA) while preserving the user's pairwise `sub`.

## Quick Start

1. Open **[app.23pass.com.au/admin?tab=login](https://app.23pass.com.au/admin?tab=login)**, create an OIDC client, and add `http://localhost:3002/auth/callback` to **Allowed Redirect URIs**.
2. Configure and start the starter:

```bash
cp .env.example .env
# Set PASS23_CLIENT_ID and COOKIE_SECRET in .env
npm install
npm run dev
```

Open [http://localhost:3002](http://localhost:3002).

## Run Tests

```bash
npm test
```
