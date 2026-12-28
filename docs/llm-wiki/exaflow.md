# Exaflow Integration and Errors

## Specifications

`SpecificationsAPI`/`SpecificationsService` GET `EXAFLOW_URL` (`/specifications/inputdata`, `/specifications/preprocessing`, `/specifications/algorithms`) per request.
- DTO defaults: null `parameters`/`required_preprocessing` become empty map/list (`AlgorithmSpecificationDTO`, `PreprocessingStepSpecificationDTO`); `PreprocessingOutputsSpecificationDTO` uses `JsonInclude.Include.ALWAYS` to preserve nulls.
- Null body or empty list throws `InternalServerError` (`500`).
- `HTTPUtil` returns empty body when `getErrorStream()` is null (`sendPost` writes char count as `Content-Length`, unused by specs/metadata). Tests: `AlgorithmSpecificationDTOTest`.

## Datasets

`DataModelService` aggregates `attributesUrl`, `datasets_variables`, `cdesMetadataUrl` over HTTP. Empty list → `NoDataModelsAvailableException` (`404`). With auth, `ClaimUtils.getAuthorizedDataModels` filters by `research_dataset_<code>` (all for `research_dataset_all`); empty → `NoAuthorizedDataModelsException` (`403`).
- `datasetClaimPrefix + datasetCode.toLowerCase()` compared case-insensitively.
- `selectDatasetVariables` and `selectDatasetEnumerations` check `code:version` first, then `code`.
- CDE precedence: if `cdesMetadata` has key `"dataset"`, its list overrides `dataModel.datasets()` even when null/empty; fallback happens only when `selectDatasetEnumerations` returns `null`.
- `keepKnownDatasetVariables` and `getAuthorizedDataModels` omit datasets with null/empty variables (UI treats lists as exhaustive). Tests: `DataModelServiceDatasetVariablesTest`, `ClaimUtilsDatasetVariablesTest`, `DataModelListingTest`.

## Submission

RabbitMQ (`ExaflowAmqpClient`, `ExaflowAmqpConfiguration`, `ExaflowTransportConfiguration`) is the sole execution transport (needs Exaflow `#673`, `#681`, `#687` consumer). Specs/metadata stay HTTP.
- Preview (`requireConsumer=true`) runs `queueDeclarePassive(requestQueue)` and fails fast (`503`) if missing or `consumerCount == 0`. Normal run (`requireConsumer=false`) queues (missing queue still fails via `mandatory` return).
- Backend never declares `requestQueue`. It declares durable quorum `replyQueue` (single replica assumed; unique name per replica) with `x-max-length-bytes: 268435456`, `x-overflow: reject-publish`. Container uses `missingQueuesFatal=false`, `autoStartup=false`.
- `ExaflowTransportConfiguration` requires non-blank distinct queues and positive timeouts (defaults in [ops#runtime](ops.md#runtime) / `application.yml`).
- `RABBITMQ_URL` uses client `setUri` (decodes `%2F`/passwords; errors omit URI). Keep `spring.rabbitmq.addresses` unset (Boot skips `%XX` decode and overrides). `exaflowRabbitAddressAligner` reapplies `setUri` and decoded `host:port`.
- `setUsePublisherConnection(true)` isolates publish blocking from reply acks; enables `mandatory`, correlated confirms, and returns. Tests: `ExaflowAmqpClientBrokerTest`, `ExaflowAmqpTransportConfigurationTest`.

## Replies

Messages are persistent UTF-8 JSON with `correlationId=requestId`, `replyTo=replyQueue`, `expiration=replyTimeout.toMillis()`.
- `awaitReply` races `future.getConfirm()` and `future` via `CompletableFuture.anyOf` under `publishTimeout` (replies/returns can beat confirms).
- Failure/timeout before confirm (nack, return, shutdown, no consumer, stalled dispatch) throws `503` (`ServiceUnavailableException`). Timeout after confirm (`AmqpReplyTimeoutException` or `replyTimeout + REPLY_MARGIN_MS`) throws `504` (`GatewayTimeoutException`).
- `dispatchPool` bounds dispatch under `publishTimeout`. `discardPending` invokes `template.returnedMessage(...)` to clear pending entries; `finally` cancels unfinished futures.
- At-least-once delivery: late/duplicate replies after timeout/cancel are acked and dropped. Tests: `ExaflowAmqpClientTest`, `AnalysisExecutionServiceContractTest`.

## Errors

`ExaflowAmqpClient.toHttpEquivalent`:

| Code | Exaflow error |
|---|---|
| 400 | `BadRequest`, `FilterError` |
| 413 | `request_too_large`, `result_too_large`, `WorkerMessageTooLargeError` |
| 422 | `invalid_request` |
| 460 | `BadUserInput`, `DataModelUnavailable`, `DatasetUnavailable` |
| 461 | `insufficient_data` |
| 462 | `AnalysisExecutionError` |
| 512 | `WorkerUnresponsiveError` |
| 513 | `WorkerTaskTimeoutError` |
| 503 | `GlobalWorkerUnavailableError` |
| 500 | Unknown or malformed failure |

Three paths:
- **Execution reply** (`convertResponseToAnalysisResult`): HTTP `200` `AnalysisDTO`. `"succeeded"` → `status=success`, raw JSON `result` (missing → `null`). Codes `400,413,422,460,461,462,512,513` → `status=error`, `{ data, type: "text/plain+error" }`. `500` → `GENERIC_ERROR_MESSAGE`; `503` logs raw, returns `BUSY_ERROR_MESSAGE`. Others → `InternalServerError`.
- **AMQP failure**: unconfirmed → HTTP `503`; confirmed timeout → HTTP `504`.
- **`ControllerExceptionHandler`** (`ErrorMessage { statusCode, timestamp, message, description }`): `BadRequest`→`400`; `Unauthorized`/`NoAuthorizedDataModels`/`TermsOfUseNotAccepted`/`UserIdentityConflict`→`403` (never `401`); `*NotFound`/`NoDataModelsAvailable`→`404`; `Conflict`→`409`; `NoContent`→`204`; `ServiceUnavailable`→`503`; `GatewayTimeout`→`504`; else redacted `500`.

Tests: `ExaflowAmqpReplyMappingTest`, `ControllerExceptionHandlerTest`, `ExaflowKMeansAndSmdContractTest`, `ExaflowPcaCreatorContractTest`, `ExaflowTTestContractTest`.
