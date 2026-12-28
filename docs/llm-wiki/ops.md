# Operations, Persistence, Build, and CI

## Runtime

All runtime config uses `${ENV:default}` in `src/main/resources/application.yml`. Key envs: `AUTHENTICATION=1`, `MIP_VERSION=dev`, `PLATFORM_DB_URL`/`PLATFORM_DB_USER`/`PLATFORM_DB_PASSWORD` (defaults in `application.yml`; override password outside local dev), `EXAFLOW_URL`, `RABBITMQ_URL`, `EXAFLOW_RABBITMQ_*`, `PLATFORM_UI_BASE_URL`, `ANALYSIS_RUN_DRAFT_TTL=PT24H`, `SESSION_IDLE_TIMEOUT=30m`, `SESSION_MAX_AGE=8h`, `COOKIE_SECURE=true`. `PLATFORM_DB_SCHEMA` is not wired.
- Logging: `src/main/resources/log4j2.yml` reads `LOG_LEVEL`/`LOG_LEVEL_FRAMEWORK` (`INFO`); `Dockerfile` sets unused `FRAMEWORK_LOG_LEVEL`.
- Health: `/services/actuator/health` (`management.health.rabbit.enabled=false`). OpenAPI disabled by default (`SPRINGDOC_ENABLED=false`).
- Auth/DPoP/timeouts: [auth.md](auth.md), [session-management.md](../context/session-management.md).

## Persistence

`PersistenceConfiguration` runs `flyway` (`initMethod="migrate"`) before the custom `LocalContainerEntityManagerFactoryBean` (`@DependsOn("flyway")`). It configures `@EnableJpaRepositories` and `setPackagesToScan` for `hbp.mip.analysis`, `hbp.mip.user`, `hbp.mip.study` — update **both** when adding a JPA package.

Validation: `application.yml` sets `spring.jpa.hibernate.ddl-auto: validate`, while `BackendPersistenceIT` explicitly injects `hibernate.hbm2ddl.auto=validate` via `BeanPostProcessor` (whether the custom factory receives the YAML property in production: `Unknown / TODO: verify`).

Migrations live in `src/main/resources/db/migration/` (`V1__InitialSchema.sql` through `V6__AnalysisStudyTerminology.sql`, which renames legacy experiment/folder/set objects to analysis/study/group and replaces `experiment_datasets_readable` with `analysis_datasets_readable`). Never edit or rename shipped migrations; append `V{n}__Description.sql`. Test setup: [testing.md](../context/testing.md).

## Build

Java 21, Maven (`pom.xml`, no `mvnw`), Spring Boot parent `4.1.2`. `mvn clean package` builds `target/platform-backend.jar`. Resources (`xml/json/csv/sql/conf/yml`) are Maven-filtered.

`Dockerfile` runs a digest-pinned multi-stage build as non-root `USER 10001` with healthcheck on `/services/actuator/health`; check its JVM/Alpine comments before changing flags or packages. Check security/BOM comments in `pom.xml` before bumping overrides. Run `pre-commit run --all-files` (no Java formatter/SAST Maven plugin configured; `Unknown / TODO: verify`).

## CI

8 workflows in `.github/workflows/`:
- PR, `push` `master`, `workflow_dispatch`:
  - `backend-tests.yml` — `clean verify -Ppostgres-integration` (`postgres:14`, `rabbitmq:4.4.1`, `RABBITMQ_TEST_URL` fixture requiring username `guest`).
  - `secrets-scan.yml` — `gitleaks dir .` (`ci/suppress_gitleaks.toml`).
- Same triggers plus Mon 02:00 UTC schedule:
  - `container-scan.yml` — image build + `ci/container_scan.py`.
  - `sca.yml` — CycloneDX SBOM + `ci/sca_scan.py`.
  - `sast.yml` — `ci/sast_scan.py` (excludes `docs/**`, `README.md`, `AGENTS.md`).
- Release/staging/mirror:
  - `publish_images.yml` (`release: [published]`) — Docker Hub + EBRAINS Harbor.
  - `publish_staging_images.yml` (`push` `staging-b`/`staging-c`, `workflow_dispatch`) — Docker Hub branch tags.
  - `ebrains.yml` (`push` `master`, `tags: ["*"]`) — mirrors to EBRAINS GitLab.

Scanner details and suppressions: [../../ci/README.md](../../ci/README.md).

## Review

Human review required for: auth/OAuth2/JWT/CSRF/NDA, raw claims and dataset/analysis access, destructive deletions, execution/drafts/RabbitMQ, Exaflow external HTTP/wire contracts (success and failure cases), Flyway migrations, secrets/env/logging, dependencies, and release/mirror workflows.

Checklist:
- Compatibility: API/DTO/route/auth/schema impact and UI/deploy coordination.
- Deletion/rollback: focused tests and rollback/restore plan for destructive deletes; migration forward-fix/reversibility, env, and image impact.
- Security/reporting: no secrets or sensitive logs; auth/CSRF intact; explain any skipped validation; follow [AGENTS.md](../../AGENTS.md).
