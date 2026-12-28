# Authentication and Security

All paths sit under `/services`.

## Chain

`SecurityConfiguration.PUBLIC_PATHS` allows `/login/**`, `/oauth2/**`, `/auth-config`, `/actuator/health/**` without login or NDA; all else requires auth.

When auth is disabled, `isLocalOrUnset(frontend.base-url)` allows only blank/unset URLs or `localhost`, `127.0.0.1`, `[::1]`; unparseable URIs throw `IllegalStateException`.

`AUTHENTICATION=0` vs `false`: `DummyClientRegistrationConfiguration` matches literal `"0"` to register a dummy `ClientRegistrationRepository` for keyless local runs. `false` disables the security branch without registering that bean.

Filter order: `FrontendRedirectCaptureFilter` before `OAuth2AuthorizationRequestRedirectFilter`; `SessionMaxAgeFilter` before `SecurityContextHolderFilter`; `TermsOfUseFilter` after `AuthorizationFilter` (not `@Component`).

CSRF (`CookieCsrfTokenRepository.withHttpOnlyFalse()`, `XorCsrfTokenRequestAttributeHandler` with null request attribute name) ignores `Authorization` starting (case-insensitive) with `"Bearer "` or `"DPoP "` and loopback `POST /logout` (`127.0.0.1`, `::1`, `0:0:0:0:0:0:0:1`) for back-channel logout. Tests: `TermsOfUseSecurityChainTest`, `LoginRedirectTest`.

## JWT

Resource-server `JwtDecoder` validators:
- `accessTokenValidator`: requires `typ == "Bearer"`, or `typ == "DPoP"` with `cnf.jkt` (blocks ID tokens). Keycloak's exact DPoP `typ` needs realm confirmation.
- `clientValidator`: requires `azp` in non-blank `{keycloakClientId, cliClientId}`; `aud` alone is insufficient.
- `audienceValidator`: if `KEYCLOAK_REQUIRED_AUDIENCE` is non-empty, `aud` must contain it.
- `cliDpopValidator`: active only when `KEYCLOAK_CLI_REQUIRE_DPOP=true` (enables `oauth2.dPoP`). Enforces `cnf.jkt` and `arrivedWithDpopScheme()` (`"DPoP"`, no space; fails closed without request scope) only for `cliClientId`; platform tokens stay Bearer. Spring's DPoP filter verifies proof signature, `htu`/`htm`, `ath`, `iat`, `cnf.jkt`, and per-replica `jti` replay.

Proxy/rollout details: [session-management.md](../context/session-management.md).

`jwtAuthenticationConverter` preserves raw authorities (no `ROLE_` prefix) from `authorities` and `resource_access.<keycloakClientId>.roles` only (never `realm_access` or other clients), falling back to scopes if both are empty. OIDC login maps `authorities` via `GrantedAuthoritiesMapperImpl`. Tests: `DpopSecurityChainTest`, `KeycloakClientValidatorTest`, `JwtAuthoritiesTest`.

## Terms

`TermsOfUseFilter` runs after `AuthorizationFilter` when auth is enabled. Exempt: `PUBLIC_PATHS`, `GET /activeUser`, `POST /activeUser/agreeNDA`.
- `ActiveUserService.agreeToNDA` throws `TermsOfUseNotAcceptedException` (`403`) unless the caller is an `OAuth2AuthenticationToken` (session-only; Bearer/DPoP denied).
- `hasAgreedToNDA` runs one lookup by username and never creates a row (`false` if `/activeUser` was never called).
- `refuseAnotherSubject` throws `UserIdentityConflictException` (`403`) when stored and authenticated known subjects differ.
- `403` renders via `HandlerExceptionResolver`, falling back to `response.sendError(403, ...)`. Tests: `TermsOfUseFilterTest`, `TermsOfUseSecurityChainTest`, `ActiveUserServiceAgreeToNDATest`.

## Sessions

`FrontendRedirectCaptureFilter` watches `<contextPath>/oauth2/authorization*`, reads `frontend_redirect` or `Referer`, and stores normalized path/query/fragment only (never host). `SpaRedirectAuthenticationSuccessHandler` prepends `frontend.base-url` (or relative path); `normalizeRedirectPath` enforces one leading slash.

`SESSION_IDLE_TIMEOUT` (`30m`) sets servlet idle timeout; `SessionMaxAgeFilter` invalidates sessions past `SESSION_MAX_AGE` (`8h`).

Back-channel logout: `HttpSessionEventPublisher` tracks session-ID rotation; `UserWideOidcSessionRegistry` wraps in-memory `InMemoryOidcSessionRegistry` (single replica), stripping `sid` when `subject` is non-null to end all user sessions, or matching `sid` alone when `subject` is null.

Portal logout redirects to `frontend.base-url`, sends `Clear-Site-Data` for `CACHE` and `STORAGE` only (not `COOKIES`), clears `JSESSIONID`, and expires `jupyterhub-hub-login` and `jupyterhub-session-id` at `/notebook/hub/` (`Secure = secureCookies && request.isSecure()`, `COOKIE_SECURE=true`). Operator details: [session-management.md](../context/session-management.md). Tests: `UserWideOidcSessionRegistryTest`, `SessionMaxAgeFilterTest`.

## Identity

`ActiveUserService.getActiveUser` reads `DefaultOidcUser` (UserInfo, then ID token) or JWT (`preferred_username`, `username`, `sub`), creating the row on first call. Updates touch only `fullname`, `email`, and unknown legacy `subjectId` (blank or `== username`); known subject mismatch throws `UserIdentityConflictException`. When auth is disabled, uses `anonymous` (`agreeNDA=true`).

`GET /services/auth-config` (`AuthConfigAPI`) returns `{ issuer, clientId }` or `404` if `issuer-uri` or `KEYCLOAK_CLI_CLIENT_ID` is blank. No `/token` endpoint exists.

`AuthenticationEventListener`: success logs username, IP, and `azp` client (never token/`sid`/`jti`). Failure logs `"unknown"`, remote address, and exception class — never `authentication.getName()` (raw token on failed Bearer). Expired JWTs (`"Jwt expired at"`) log at `DEBUG`; others at `WARN`. Tests: `ActiveUserServiceSubjectTest`, `AuthConfigAPITest`, `AuthenticationEventListenerTest`.
