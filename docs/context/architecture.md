# Architecture

## App Type
This is a backend service for the Medical Informatics Platform. It is a Java 21 Spring Boot application built with Maven and packaged as a jar or Docker image.

## High-Level Structure
The application entrypoint is `hbp.mip.MIPApplication`. APIs are grouped by feature package:

- `algorithm`: runs analyses through Exaflow (for the `analysis` package) and exposes Exaflow's inputdata, preprocessing and algorithm specifications (`/specifications/*`).
- `datamodel`: exposes data models and dataset metadata from Exaflow, filtered by user claims when authentication is enabled.
- `analysis`: manages platform Analysis records and the preview/run/save workflow.
- `study`: owns Studies, Analysis Groups, and ordered Analysis memberships.
- `user`: resolves the active user from OAuth2/OIDC or JWT authentication and persists user profile/NDA state.
- `configurations`: configures security, OAuth2/OIDC, JWT authority mapping, persistence, Flyway, OpenAPI, and SPA redirects.
- `utils`: shared HTTP, JSON, logging, claim, resource, and exception utilities.

```mermaid
flowchart TD
  Client[Client or frontend] --> API[Spring REST API under /services]
  API --> Service[Feature services]
  Service --> Repo[Spring Data repositories]
  Repo --> DB[(PostgreSQL)]
  Service --> Exaflow[Exaflow services]
  API --> Auth[Spring Security OAuth2/JWT]
  Auth --> Keycloak[Keycloak/OIDC]
```

## Request and Data Flow
- HTTP requests enter controllers named `*API`.
- Controllers create a `hbp.mip.utils.Logger` with active user and endpoint context, then delegate to services.
- Services enforce business rules, authorization checks, external calls, and persistence workflows.
- Repositories and JPA `*DAO` entities handle database access for users and analyses.
- DTOs are returned from controllers as API response shapes.
- Exceptions are mapped by `ControllerExceptionHandler`.

## Module Boundaries
- Controllers should stay thin and avoid direct database or Exaflow logic.
- Services own feature behavior and should call repositories/utilities as needed.
- Repositories should stay focused on persistence and query helpers.
- Shared utilities should remain generic; feature-specific logic belongs in the feature package.
- Security behavior belongs in `configurations` and authorization helper logic in `ClaimUtils` or the owning service.

## Dependency Direction
Feature APIs depend on feature services. Feature services may depend on repositories, DTOs/DAOs, and shared utilities. Shared utilities should not depend on feature services. Configuration code may wire framework infrastructure but should not contain feature workflows.

## Persistence Layer
Persistence is configured in `PersistenceConfiguration`.

- Data source properties come from `spring.datasource`.
- Flyway runs at startup through a `flyway` bean.
- JPA scans `hbp.mip.analysis`, `hbp.mip.study`, and `hbp.mip.user`.
- Shipped migrations V1–V5 create the historical schema. V6 renames records to `analysis`, `analysis_run`, `study`, `analysis_group`, and `study_member`, with complete requests in `analysis_request`.
- Flyway owns schema changes. PostgreSQL integration tests explicitly validate JPA mappings against the migrated schema.

## API Layer
The servlet context path is `/services`. Main endpoints include:

- `/specifications/{inputdata,preprocessing,algorithms}`
- `/data-models`
- `/analyses` (`/analyses/preview` computes without storing, `/analyses/runs` computes and keeps the result, `POST /analyses` saves a kept run)
- `/studies` (owner-scoped Study, Analysis Group, and membership operations)
- `/activeUser`

OpenAPI is configured by `OpenApiConfig` and springdoc dependencies.

## Authentication and Authorization
`SecurityConfiguration` supports:

- OAuth2 login for browser/session clients.
- JWT bearer token authentication for API clients.
- Keycloak/OIDC provider configuration.
- CSRF protection for cookie-authenticated clients, with bearer-token requests ignored.
- Raw authority mapping for claims and Keycloak roles, intentionally without adding a `ROLE_` prefix.
- Anonymous development behavior when `authentication.enabled` is disabled.

Authorization-sensitive logic appears in `ClaimUtils`, `AnalysisService`, `DataModelService`, and active user handling.

## Execution and External Services
- `SpecificationsService` fetches inputdata, preprocessing, and algorithm specifications from Exaflow per request.
- `AnalysisService` executes preview/run synchronously through `AnalysisExecutionService`. Preview stores nothing; successful runs retain owner-only drafts. Save copies a retained result without execution.
- Data model and algorithm metadata are fetched through `HTTPUtil` using configured Exaflow URLs.
- Analysis execution runs exclusively over RabbitMQ. `AnalysisExecutionService` publishes the JSON request body to Exaflow's request queue via `ExaflowAmqpClient` and waits on a backend-owned reply queue. Specifications and metadata stay on `EXAFLOW_URL`. It requires an Exaflow build that includes madgik/exaflow#673, madgik/exaflow#681 and madgik/exaflow#687 with its RabbitMQ consumer enabled. Replies are at-least-once; a duplicate or late reply is acked and dropped. Transient previews (`POST /analyses/preview`) check `consumer_count == 0` and fail fast with HTTP 503; normal runs (`POST /analyses/runs`) queue in RabbitMQ and rely on `mandatory` return for a missing request queue. A confirmed publish that gets no reply within the reply timeout is HTTP 504. Both use a fixed message. `RABBITMQ_URL` is parsed with the RabbitMQ client's `setUri` so `%2F` and encoded passwords match Exaflow.

## Config and Environment Model
- All runtime config is in `src/main/resources/application.yml` with `${ENV:default}` placeholders.
- Containers pass environment variables (see `mip/deployment`); no separate config template is rendered at startup.
- Important config areas include datasource, OAuth2/Keycloak, authentication flags, Exaflow HTTP URLs (specs/metadata), RabbitMQ analysis transport (`RABBITMQ_URL`, request/reply queue names, reply and publish timeouts), frontend base URL, `MIP_VERSION`, `ANALYSIS_RUN_DRAFT_TTL`, and logging. Rabbit health is disabled so a broker outage does not mark the API down.
- Do not introduce direct environment reads in business logic; route configuration through Spring properties.

## Known Gaps
- No Maven wrapper.
- No Docker Compose or local database bootstrap file found.
- No dedicated Java lint/formatter/static-analysis command found.
- External service contracts for Exaflow are inferred from URLs and DTOs, not from a committed schema.
