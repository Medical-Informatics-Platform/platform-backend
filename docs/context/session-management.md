# Session Management

What ASVS 5 V7.1 asks to document. Values are defaults in `application.yml`; operators can override them.

## Timeouts

| Session | Idle | Maximum | Set by |
|---|---|---|---|
| Portal (`JSESSIONID`) | 30 minutes (`SESSION_IDLE_TIMEOUT`) | 8 hours (`SESSION_MAX_AGE`) | This backend |
| Bearer access token | None | About 5 minutes | Keycloak realm |
| Laptop sign-in (offline refresh token) | 30 days | 180 days | Keycloak client `mip-cli-<federation>` |
| Keycloak SSO | Realm setting | Realm setting | EBRAINS |
| JupyterHub | Not set here | Not set here | JupyterHub defaults |

Why these values: MIP handles research data, not transactions, and analyses run for a working day. 8 hours bounds how long roles taken at login stay in effect. Because Keycloak SSO usually survives, an ended portal session normally signs in again without a password. MFA and NIST 800-63B re-authentication rules depend on EBRAINS; Unknown / TODO: verify with its operators.

## Concurrent sessions

Not limited. One account may hold several portal sessions, laptop sign-ins and a hub session. Reaching a limit therefore has no behaviour to describe.

## How the systems end sessions

| Event | Portal | Bearer tokens | Laptop sign-in | JupyterHub |
|---|---|---|---|---|
| Portal sign-out | Ended here and at Keycloak | Expire within minutes | Not affected | Its login cookies are expired on sign-out; a notebook server's own cookie lasts until the next token refresh, which is refused |
| Keycloak ends the session, or an admin uses *Sign out* on the user | Portal sessions end by back-channel logout, if configured below (all sessions when the logout token has a subject; only the matching `sid` when it has no subject) | Expire within minutes | Refused at next renewal | Refused at next token refresh |
| Keycloak disables the user, without *Sign out* | Continues until a timeout (at most 8 hours): Keycloak sends no logout | Refused at next renewal | Refused at next renewal | Refused at next token refresh |
| `mip logout` | Not affected | Expire within minutes | Revoked | Not affected |
| Role removed in Keycloak | At next login, at most 8 hours | Within minutes | At next renewal | At next token refresh |

## Operator setup

- Back-channel logout needs the platform client's *Backchannel Logout URL* set to `https://<publicHost>/services/logout/connect/back-channel/keycloak`. Without it, a signed-out user's portal session lasts until one of the timeouts above.
- The back-channel session registry is in memory: this works with one backend replica.
- A back-channel logout carrying a subject ends all of that user's portal sessions (`UserWideOidcSessionRegistry` strips `sid` because Keycloak's user logout names only one session). A logout token without a subject removes only its matching `sid`.
- Set `KEYCLOAK_REQUIRED_AUDIENCE` once all of a federation's clients issue tokens naming it in `aud`. Empty means `aud` is not checked; `azp` always is.
- DPoP for the laptop client: with `KEYCLOAK_CLI_REQUIRE_DPOP=true`, the laptop client's (`mip-cli-<federation>`) tokens must be DPoP-bound (RFC 9449) and arrive with the `DPoP` scheme, and Spring verifies the proof (signature, `htu`/`htm`, `ath` = SHA-256 of the access token, `iat`, replay, and `cnf.jkt`). Platform-client tokens keep working over `Bearer`. Keep `KEYCLOAK_CLI_REQUIRE_DPOP=true` enabled until a backend release makes enforcement unconditional and retires the option (it currently defaults to `false` in `application.yml`, so unsetting it disables both the CLI binding check and Spring's DPoP filter). The proof's `htu` uses `request.getRequestURL()` with `server.forward-headers-strategy: native`, so the proxy must preserve the public scheme and host (local Platform UI `965bff53` sets `Host $host` and `X-Forwarded-Proto $mip_forwarded_proto` for the backend location, without `X-Forwarded-Host`; verify deployment-specific forwarding separately).
- Turn-on order: while the flag is off, a DPoP-bound token sent with `Bearer` is accepted without a proof (the binding is not enforced). With the flag on before clients send DPoP, every laptop user fails. Turn on Keycloak DPoP for the laptop client, this flag, and a DPoP-capable mip client release in one change window.
- The proof replay check keeps recent `jti` values in memory, per backend replica: with more than one replica, a proof can be replayed on another replica within the short `iat` window (it stays bound to one method and URL). Acceptable for now; use a shared cache if it matters later.
- JupyterHub login cookies expired on portal sign-out are marked Secure when the request is HTTPS (`COOKIE_SECURE`, default true, including `X-Forwarded-Proto`). Set `COOKIE_SECURE=false` for a portal served over plain HTTP, so those cookies can still be cleared.

## Not available

- Administrators cannot end one portal session from an interface. To remove someone at once, disable the user in Keycloak and then use *Sign out* on that user; this needs back-channel logout. Restarting the backend ends all.
- Users cannot list their portal sessions. The Keycloak account console lists its own sessions.
