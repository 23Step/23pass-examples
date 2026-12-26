# Hono + `@23pass/node`: Site Guard (Route Guard & Action Guard) Starter

A minimal, production-ready Hono server demonstrating both application-layer 23Pass integrations:

1. **Route Guard Middleware (`createHonoMiddleware`)** — syncs your site's route rules & post-quantum `ML-DSA-87` JWKS from the 23Pass Dashboard (with a local fallback policy), verifies sealed `__Host-23pass_session` cookies in `<0.1 ms`, and enforces per-route assurance tiers (`lite`, `standard`, `strong`).
2. **Action Guard (`/sdk.js` + `verifyPass23Token()`)** — embeds the browser widget inside a sensitive form (`POST /api/transfer`) and atomically redeems the single-use `23pass_token` server-side.

Live hosted counterpart: **[demo.23pass.com.au](https://demo.23pass.com.au)**

## Quick Start

```bash
cp .env.example .env
# Edit .env with PASS23_SITE_KEY and PASS23_SECRET_KEY from https://app.23pass.com.au
npm install
npm run dev
```

Open [http://localhost:3001](http://localhost:3001).

## Routes

| Route | Protection | Description |
| --- | --- | --- |
| `GET /` | Public (`0 ms` passthrough) | Overview + Action Guard form |
| `GET /banking/accounts` | `foreign_only` (`lite`) | Instant AU domestic fast-path; gates overseas & AU VPN traffic |
| `GET /statements/tax` | `all_traffic` (`lite`) | Requires AU SMS / Bank verification for all visitors |
| `GET /transfers/wire` | `all_traffic` (`standard`) | Requires ephemeral AU Photo ID + 3D Selfie |
| `GET /vault/treasury` | `all_traffic` (`strong`) | Requires 3-Factor (SMS + AU Photo ID + APRA Bank) |
| `POST /api/transfer` | `verifyPass23Token()` | Atomic server-side verification of Action Guard `23pass_token` |
| `GET /health` | Bypassed | Minimal JSON health check |

## Local Geo Testing

When `ALLOW_INSECURE_LOCAL_COOKIE=true` on `localhost`, you can simulate domestic vs. overseas traffic using `X-23Pass-Dev-Country`:

```bash
# Simulated Australian residential visitor -> 200 OK (domestic_fastpath)
curl -i -H "X-23Pass-Dev-Country: AU" http://localhost:3001/banking/accounts

# Simulated overseas visitor -> 302 redirect to https://auth.23pass.com/verify
curl -i -H "X-23Pass-Dev-Country: US" http://localhost:3001/banking/accounts
```

## Run Tests

```bash
npm test
```
