# Analyses and Studies

## Execution

`POST /analyses/preview` and `POST /analyses/runs` call `AnalysisService.executeAnalysis`:
- `AnalysisExecutionService.requireRunnable` runs before dataset authz; null `analysisRequest` or missing `algorithm.name`/`inputdata` returns `400`.
- Preview sets `requireConsumer=true` (fail fast if no Exaflow consumer; [exaflow#submission](exaflow.md#submission)) and persists nothing. Run sets `requireConsumer=false`, assigns UUID `request_id`, and returns it as `uuid` (`runId`).
- Only `status == success` calls `keepRun` to save an owner-only draft in `analysis_run`. Errors (HTTP `200`, `status=error`) are not retained.
- `keepRun` catches purge (`deleteCreatedBefore`) and `save` errors so failed housekeeping never blocks returning the result (failed save yields `404` later). Tests: `AnalysisAPITest`, `AnalysisExecutionServiceRequestIdTest`.

## Save

`POST /analyses` (`SaveAnalysisRunDTO { runId, name }`):
- Blank `name`/`runId` or malformed UUID (`AnalysisRepository.parseUuid`) returns `400`.
- `loadKeptRun` enforces owner-only access and creation TTL (`ANALYSIS_RUN_DRAFT_TTL`, default `PT24H`). Missing, expired, and foreign drafts all return `404`.
- `AnalysisRepository.createAnalysisFromRun` keeps the draft (repeat saves allowed) and assigns a fresh `UUID.randomUUID()`.
- Copies `analysisRequest`, `algorithmId`, `result`, `created`, `finished`, `mipVersion`; trims `name`; sets `status=success`; returns `201` (`includeResult=false`). Does not rerun or recheck dataset access (checked at run time). Tests: `AnalysisServiceRunSaveTest`, `AnalysisServiceMipVersionTest`.

## Visibility

`allDatasets()` returns `datasets` unchanged when `datasets` is null/empty or `validation_datasets` is null; else concatenates both.

Execution authz (`AnalysisService.validateDatasetAccess` → `ClaimUtils.validateAccessRightsOnDatasets`): when auth is enabled, null/empty primary datasets return `400` (including for `research_dataset_all`), and unauthorized selected or validation datasets return `403`, before submission.

Direct read (`AnalysisService.canRead`): allowed when auth is disabled, caller is owner, caller has `research_experiment_all`, or `shared == true` and `ClaimUtils.hasAccessRightsOnDatasets` passes for `allDatasets()` (`false` if null/empty).

`research_dataset_all` asymmetry (existing behavior; do not normalize silently):
- **Direct read (`canRead`)**: `hasAccessRightsOnDatasets` returns `false` for null/empty `allDatasets()`, denying legacy empty-dataset shared analyses.
- **List (`sharedAndReadable`)**: `usableDatasets` returns `null` for `research_dataset_all`, omitting `DatasetsReadable` so only `shared = true` applies and empty/malformed shared rows are listed.

List scoping (`buildAnalysisSpecification`): chooses scope first — `mine` (`MyAnalysis`, ignores `includeShared`), `notMine` (`NotMyAnalysis` + `sharedAndReadable(true)`), `!authEnabled`/`research_experiment_all` (conjunction), else `MyAnalysis OR sharedAndReadable(includeShared)` — then applies `name`, `algorithm`, `AnalysisWithShared(shared)`, `viewed`, and `orderBy` to **every** scope (so explicit `shared` still filters `mine`, `notMine`, and privileged scopes).

SQL: `AnalysisSpecifications.DatasetsReadable` calls `analysis_datasets_readable` (`V6__AnalysisStudyTerminology.sql`): requires non-empty array `inputdata.datasets`, treats absent/`null` `validation_datasets` as `[]`, checks lowercase membership, returns `FALSE` on `data_exception`, and runs before pagination/totals. Tests: `AnalysisServiceSharedAccessTest`, `BackendPersistenceIT`.

## Mutations

`PATCH /analyses/{uuid}` and `DELETE /analyses/{uuid}` are owner-only (`research_experiment_all` gets `403` on foreign rows).

`PATCH` runs `verifyNonEditableFieldsAreNotBeingModified` **before** authz: non-null `uuid`, `createdBy`, `created`, `updated`, `finished`, `result`, `status`, or `analysisRequest` returns `400`. `mipVersion` and empty `name` (`""`) are ignored. Only non-empty `name`, non-null `shared`, and non-null `viewed` update (plus `updated`).

`DELETE /analyses/{uuid}` returns `200` (empty body), unlike Study `DELETE` (`204`). Persistence errors throw `InternalServerError`. Tests: `AnalysisAPITest`.

## Results

`RawJson` (`@JsonValue @JsonRawValue`) keeps Exaflow integers and explicit `null`s despite global `non_null`. `AnalysisRequestDTO.fromStored` catches `JsonParseException` (logs class only) and returns `null`.

`GET`/`PATCH /analyses/{uuid}` and execution include `result`; `GET`/`POST /analyses` set `includeResult=false`. `MAX_PAGE_SIZE = 50` (`400` if exceeded); empty page returns bodyless `204`. `AnalysisWithName` uses case-insensitive `LIKE` (appends `%` only if absent); `algorithm` matches `algorithmId` case-insensitively.

Sort allow-list (`properColumnToBeOrderedBy`): `uuid`, `name`, `created_by_username`, `algorithm`→`algorithmId`, `created`, `status`, `shared`, `viewed` (`400` otherwise). Note: `AnalysisDAO` exposes `createdBy`, not `created_by_username`; verify sorting before relying on it. Tests: `AnalysisDTOResultTest`, `AnalysisRequestDTODeserializationTest`.

## Studies

Owner-scoped Studies, Analysis Groups, and ordered memberships under `/studies` (`StudyAPI`, `StudyService`). Studies reference Analyses (`study_member`), never copy or delete them.
- Foreign/missing Study or group returns `404` (never `403`). Linking checks `assertAnalysisAccessible` (`403` if unreadable).
- One row per `(study_id, analysis_id)` (`uq_study_member`): at most one group per Study. Orders: `sort_order`, `study_position`, `group_position` (1-based, then `max+1`).
- Null/blank `groupId` on `PATCH /studies/{studyId}/members/{analysisId}/group` ungroups while staying in the Study. `deleteGroup` nulls members' group/position before deleting. Add/move/remove are idempotent.
- Statuses: `200` reads/updates (`StudyDTO`); `201` create Study/group; `204` `DELETE /studies/{studyId}`.
- Names: collapse whitespace, trim, truncate to `60`; case-insensitive uniqueness per owner (Study) or Study (groups may match Study name).
- `findByIdForUpdate` (`PESSIMISTIC_WRITE`) locks `addAnalysis`, `removeAnalysis`, `createGroup`, `deleteGroup`, `updateGroupMembership` — not `createStudy`, `renameStudy`, `deleteStudy`, `renameGroup`.
- `saveAndFlush` maps SQLSTATE `23505` only to `409 ConflictException` (other integrity errors stay `500`). Tests: `StudyAPITest`, `StudyServiceTest`, `StudyDTOTest`.
