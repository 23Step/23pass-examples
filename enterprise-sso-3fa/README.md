# Enterprise Workforce SSO & OIDC 3FA / 4FA Step-Up Starter

A minimal Hono starter showing how an internal enterprise portal enforces tiered Australian assurance levels via standard OpenID Connect (`acr_values` + PKCE `S256` + `RS256` JWKS):

| Route | Required Tier | `acr_values` |
| --- | --- | --- |
| `GET /workspace` | **Lite** (SMS / Bank / Passkey) | `urn:23pass:strength:lite` |
| `GET /workspace/exports` | **Standard** (+AU Photo ID & Selfie) | `urn:23pass:strength:standard` |
| `GET /workspace/treasury` | **Strong 3FA** (SMS + Photo ID + APRA Bank) | `urn:23pass:strength:strong` |
| `GET /workspace/break-glass` | **Strong 3FA + 4FA FIDO2 Hardware Key (AAL3)** | `urn:23pass:strength:strong:hwk` |

Live hosted counterpart: **[demo-enterprise-sso.23pass.com.au](https://demo-enterprise-sso.23pass.com.au)**

## Quick Start

1. Register an OIDC client at **[app.23pass.com.au/admin?tab=oidc](https://app.23pass.com.au/admin?tab=oidc)** and add `http://localhost:3003/auth/callback` to **Allowed Redirect URIs**.
2. Configure and start:

```bash
cp .env.example .env
# Set PASS23_CLIENT_ID and COOKIE_SECRET in .env
npm install
npm run dev
```

Open [http://localhost:3003](http://localhost:3003).

## Wiring 23Pass as a 3FA Provider in Your Enterprise IdP

23Pass exposes standard OIDC 1.0 discovery at `https://auth.23pass.com/.well-known/openid-configuration` and `RS256` JWKS at `https://auth.23pass.com/.well-known/oidc-jwks.json`:

- **Microsoft Entra ID (External Authentication Method / EAM):** Configure Discovery Endpoint `https://auth.23pass.com/.well-known/openid-configuration`, App ID / Client ID from `app.23pass.com.au/admin?tab=oidc`, and target Conditional Access policies to require the 23Pass EAM.
- **Okta (Custom OIDC IdP / Routing Rules):** Set Issuer `https://auth.23pass.com`, Authorization `/oidc/authorize`, Token `/oidc/token`, JWKS `/.well-known/oidc-jwks.json`, and map `kyc_strength` + `hardware_key_verified` into Okta Authentication Policies.
- **Cloudflare Access / Auth0 / Keycloak / AWS Cognito:** Add a generic OIDC provider pointing to `https://auth.23pass.com` with `scope=openid profile pass23:assurance` and optional `acr_values=urn:23pass:strength:strong:hwk`.

## Run Tests

```bash
npm test
```
