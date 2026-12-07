# IdP and OAuth/OIDC profile (`--authz`, and full audits that detect one)

Phase 6a add-on. Applies when Phase 0 found an identity provider, an OAuth/OIDC authorization
server, an auth gateway, or a client that validates tokens itself (`recon.md` lists the signals).
For these repos the real risk is not object-level IDOR: it is whether the protocol checks hold. A
`--quick` run has none of this and says so in Coverage.

Every check below means **open the implementation**. A config flag, a comment or a library name is
a claim, not a control (SKILL.md). Enumerate the endpoints first (`/authorize`, `/token`, `/userinfo`,
`/introspect`, `/revoke`, `/jwks`, `/logout`, client registration, any admin API) and record
`endpoints: <enumerated>/<checked>` for Coverage. Batch them to fresh `security-audit-verifier` agents
as with routes (`triage.md`).

## The checks, most damaging first

| # | Check: what must be true in the code | Fails when | Severity if it fails |
|---|---|---|---|
| 1 | **`redirect_uri` is compared to the registered value by exact string equality**, at `/authorize` **and** again at `/token` | prefix, suffix, substring, regex or wildcard match; comparison after URL-normalising or decoding; a registered host that allows any path or subdomain; the check at `/authorize` only | Critical on an IdP: authorization-code theft is account takeover |
| 2 | **PKCE.** Required for public clients (SPA, mobile), accepted methods `S256` only, verifier checked at `/token` against the challenge stored with the code | `plain` accepted; missing `code_challenge` silently skips the check; verifier never compared; challenge not bound to the code | High; Critical with #1 |
| 3 | **`state` round-trips and is verified by the client; `nonce` is placed in the ID token and verified by the relying party** | server drops or rewrites `state`; client never compares it; nonce generated but not checked | High (login CSRF, token replay) |
| 4 | **Authorization code**: single use, short TTL (minutes), bound to `client_id`, `redirect_uri` and the user's session; reuse revokes what it issued | reusable code; no binding; long or no expiry | High |
| 5 | **Token validation**: signature verified before any claim is read; `iss` equals the expected issuer; **`aud` equals this API or client**; `exp`/`nbf` enforced; algorithm from an allowlist, never from the token header | `alg: none` or HS256 accepted for an RSA key; `aud` never checked; `jku`/`x5u`/`jwk` header honoured; `ignoreExpiration`, `verify=False`; `kid` resolved from anything but the own JWKS | Critical to High |
| 6 | **Client authentication at `/token`**: secret compared in constant time; confidential clients cannot be downgraded to public by omitting the secret; `private_key_jwt` assertions check `aud`, `exp` and `jti` replay | `client_id` alone accepted for a confidential client; `==` on secrets; assertion replayable | High |
| 7 | **Scopes and claims**: granted scopes are a subset of the client's registered scopes; `/userinfo` returns only claims for granted scopes; the access token's audience limits where it works | scope escalation by parameter; token valid for every resource server | High |
| 8 | **Refresh tokens**: rotated on use, reuse detected and the family revoked, bound to the client, revoked on logout and password change | static refresh token; reuse accepted | Medium to High |
| 9 | **Sessions and logout**: new session ID on login (no fixation); `post_logout_redirect_uri` validated like #1; CSRF protection on login and consent forms; cookies `Secure`, `HttpOnly`, `SameSite` | open redirect on logout or the error path; consent skippable by crafted request | Medium to High |
| 10 | **Discovery and JWKS**: the issuer in `/.well-known/openid-configuration` equals the one in tokens; the JWKS serves public members only | private members (`d`, `p`, `q`, `dp`, `dq`, `qi`) in the JWKS; issuer built from the `Host` header | Critical (private key) / High |
| 11 | **Dynamic client registration and admin APIs** are authenticated, and cannot set `redirect_uris`, `jwks_uri` or `sector_identifier_uri` to internal addresses | unauthenticated registration; server-side fetch of a client-supplied URL (SSRF) | High |
| 12 | **Federated login and account linking**: link only on `email_verified: true`; `sub` is stable and is not the email | auto-linking to an existing local account on an unverified email | High (account takeover) |
| 13 | **Rate limiting and enumeration** on `/token`, login, introspection and password reset | no limit; distinguishable "no such user" responses | Medium |

## Grep leads (names only; then open the file)

Use the Grep tool with `output_mode: "files_with_matches"`, then read the hit.

- Redirect comparison: `redirect_uri|redirectUri|redirect_url` in the same file as `startswith|HasPrefix|indexOf|includes\(|\.match\(|regexp|Regex|Contains`
- PKCE: `code_challenge|codeChallenge|S256|"plain"|code_verifier`
- Token validation: `algorithms\s*[:=]|alg\b.*none|ignoreExpiration|verify_signature|verify\s*=\s*False|audience|issuer|jku|x5u|InsecureSkipVerify`
- State and nonce: `\bstate\b|\bnonce\b` near `authorize|callback`
- Secret comparison: `client_secret` in a file with `==`, `===` or `strcmp` instead of `timingSafeEqual|compare_digest|ConstantTimeCompare|hmac.compare`
- JWKS: `jwks` handlers that serialise a whole key object rather than its public part
- Open redirects: `redirect\(|Redirect\(|Location` fed from a request parameter (`post_logout_redirect_uri`, `next`, `returnTo`)

## What not to do

Do not "test" an IdP by registering clients or minting tokens on a live deployment: that is the
live-host gate in SKILL.md and the `/security-audit-dast` skill. Everything here is code reading.
