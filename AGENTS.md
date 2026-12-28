# Agent Instructions

Spring Boot / Java 21 MIP backend (Maven, no wrapper, `/services`, PostgreSQL, Flyway, Keycloak, Exaflow). Before editing, open [docs/llm-wiki/README.md](docs/llm-wiki/README.md) and load only the matching section.

## Layering & Conventions
- `*API` delegates to `*Service` (logic, authz, external calls); `*Repository`/`*DAO` persist; `*DTO` records define wire shapes; `hbp.mip.utils` holds shared helpers; `configurations` wires infra. Tests mirror `src/main/java/hbp/mip` under `src/test/java/hbp/mip`.
- 4-space indent, constructor injection, `final` fields where practical (`@Value` fields are mutable).
- Use `hbp.mip.utils.Logger` and custom exceptions mapped by `ControllerExceptionHandler`.
- Preserve raw authority strings (e.g., `research_dataset_*`); never add `ROLE_`.
- Put runtime settings in `src/main/resources/application.yml` as `${ENV:default}`; never read env vars in feature code.

## Forbidden & Sensitive
- No product code edits on doc-only tasks, edits to shipped Flyway migrations, silent catches, global mutable state, or unjustified dependency changes.
- Never log or commit secrets, tokens, credentials, cookies, or sensitive payloads.
- Document compatibility and migration notes before changing public API shapes, routes, auth semantics, or schema.
- Ask approval before high-output commands (`find .`, `ls -R`, `tree`, unbounded `cat`/`sed`, unfiltered `rg`, large `git diff`, full logs, `mvn -X`, recursive `target`/`.git` dumps). Use targeted `rg --files`, `rg -n`, `sed -n`, `git diff --stat`, and tailed logs.
- Human review required: auth/OAuth2/JWT/CSRF/NDA, claims/dataset/analysis access, deletion, execution/RabbitMQ, migrations, secrets/logging, dependencies, release/mirror workflows ([ops.md#review](docs/llm-wiki/ops.md#review)).

## Validation & Reporting
- Checks: `mvn test`, `mvn clean package`, `mvn -Ppostgres-integration verify` ([testing.md](docs/context/testing.md)), `pre-commit run --all-files`. Explain any skipped check.
- Report: summary, files, checks/results, risks, rollback, config/env/migration impact, API snippets when behavior changes.
- Conventional Commits, minimal diff, focused tests for behavior changes, mark uncertainties `Unknown / TODO: verify`.
