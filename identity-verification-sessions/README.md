# 23Pass™ Identity Verification Sessions Starter

Minimal Hono starter demonstrating programmable **23Pass Identity** Verification Sessions (`document_selfie`, `age_check`, `bank_and_id`, `australian_human`), early APP 9 redaction, and `HMAC-SHA256` signed webhook verification (`X-23Pass-Signature`) using `@23pass/node` and `@23pass/js`.

## Endpoints

- `GET /` — Minimal demo UI to create a Verification Session, launch hosted verification, inspect the authoritative report, or redact ephemeral session data.
- `POST /api/identity/sessions` — Calls `createIdentitySession()` on the backend and returns only `{ id, client_secret, url, status, type, expires_at }` to the browser.
- `GET /api/identity/sessions/:id` — Calls `getIdentitySession()` to fetch the authoritative Verification Report from `https://app.23pass.com.au`.
- `POST /api/identity/sessions/:id/redact` — Calls `redactIdentitySession()` to purge ephemeral disclosed claims and metadata immediately.
- `POST /api/webhooks/23pass` — Reads the raw unparsed request body, verifies `X-23Pass-Signature` via `verify23PassWebhookSignature()`, and records verified `identity.session.*` events.

## Quick Start

```bash
cp .env.example .env
npm install
npm run dev
```

Run automated tests without live credentials:

```bash
npm test
```
