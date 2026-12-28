# Backend LLM Wiki

Router for [AGENTS.md](../../AGENTS.md). Read only the matching section; stop at the source anchor if sufficient.

| Task | Section | Anchor |
|---|---|---|
| Public paths, `0` vs `false`, filters, CSRF | [auth#chain](auth.md#chain) | `SecurityConfiguration` |
| JWT validators, DPoP, proxy, authorities | [auth#jwt](auth.md#jwt) | `dpopValidator` |
| NDA gate, exemptions, session accept | [auth#terms](auth.md#terms) | `TermsOfUseFilter` |
| Redirects, timeouts, back-channel logout | [auth#sessions](auth.md#sessions) | `UserWideOidcSessionRegistry` |
| User upsert, legacy `sub`, auth logs | [auth#identity](auth.md#identity) | `ActiveUserService` |
| Timeouts, ASVS V7.1, operator rollout | [session-management](../context/session-management.md) | `application.yml` |
| Preview vs run, drafts, purge errors | [analyses#execution](analyses.md#execution) | `executeAnalysis` |
| Save run, TTL, repeat save | [analyses#save](analyses.md#save) | `saveAnalysisRun` |
| Read authz, filtering, dataset claims | [analyses#visibility](analyses.md#visibility) | `canRead` |
| Analysis PATCH/DELETE, immutable fields | [analyses#mutations](analyses.md#mutations) | `AnalysisAPI` |
| Raw JSON, malformed JSON, sort/page | [analyses#results](analyses.md#results) | `RawJson` |
| Studies, groups, locks, `23505` | [analyses#studies](analyses.md#studies) | `StudyService` |
| Spec endpoints, DTO defaults, `HTTPUtil` | [exaflow#specifications](exaflow.md#specifications) | `SpecificationsService` |
| Dataset claims, version keys, CDEs | [exaflow#datasets](exaflow.md#datasets) | `DataModelService` |
| AMQP submit, consumer check, queues | [exaflow#submission](exaflow.md#submission) | `ExaflowAmqpClient` |
| Correlation, confirm race, timeouts | [exaflow#replies](exaflow.md#replies) | `awaitReply` |
| Error map, HTTP 200 vs 503/504 | [exaflow#errors](exaflow.md#errors) | `convertResponseToAnalysisResult` |
| Env defaults, logging, health, OpenAPI | [ops#runtime](ops.md#runtime) | `application.yml` |
| Flyway, JPA packages, validation | [ops#persistence](ops.md#persistence) | `PersistenceConfiguration` |
| Maven, JDK, Docker, overrides | [ops#build](ops.md#build) | `pom.xml` |
| Workflows, scans, release, mirror | [ops#ci](ops.md#ci) | `.github/workflows/` |
| Review triggers, rollback, reporting | [ops#review](ops.md#review) | `AGENTS.md` |
| PostgreSQL/RabbitMQ test setup | [testing](../context/testing.md) | `BackendPersistenceIT` |
