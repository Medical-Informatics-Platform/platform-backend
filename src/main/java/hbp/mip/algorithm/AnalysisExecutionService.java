package hbp.mip.algorithm;

import hbp.mip.utils.Exceptions.BadRequestException;
import hbp.mip.utils.Exceptions.InternalServerError;
import hbp.mip.utils.JsonConverters;
import hbp.mip.utils.Logger;
import hbp.mip.utils.RawJson;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.UUID;

@Service
public class AnalysisExecutionService {

    private static final String GENERIC_ERROR_MESSAGE =
            "Something went wrong. Please inform the system administrator or try again later.";
    static final String BUSY_ERROR_MESSAGE =
            "The platform is busy running other analyses. Please try again in a few minutes.";

    private final ExaflowAmqpClient amqpClient;

    public AnalysisExecutionService(ExaflowAmqpClient amqpClient) {
        this.amqpClient = amqpClient;
    }

    /** Rejects with 400 a payload Exaflow cannot run, before any access check or persistence touches it. */
    public static void requireRunnable(AnalysisRequestDTO analysisRequest, Logger logger) {
        String missing = analysisRequest == null ? "analysisRequest"
                : analysisRequest.algorithm() == null || analysisRequest.algorithm().name() == null ? "algorithm.name"
                : analysisRequest.inputdata() == null ? "inputdata"
                : null;
        if (missing != null) {
            String errorMessage = "Missing required " + missing + ".";
            logger.warn(errorMessage);
            throw new BadRequestException(errorMessage);
        }
    }

    /** Submits a transient preview and fails fast if Exaflow has no active consumer. */
    public AnalysisResultDTO previewAnalysis(UUID requestId, AnalysisRequestDTO analysisRequest, Logger logger) {
        return execute(requestId, analysisRequest, true, logger);
    }

    /** Submits a normal analysis run, letting RabbitMQ buffer it if Exaflow is transiently restarting. */
    public AnalysisResultDTO runAnalysis(UUID requestId, AnalysisRequestDTO analysisRequest, Logger logger) {
        return execute(requestId, analysisRequest, false, logger);
    }

    private AnalysisResultDTO execute(UUID requestId, AnalysisRequestDTO analysisRequest, boolean requireConsumer,
            Logger logger) {
        AnalysisRequestDTO requestWithId = new AnalysisRequestDTO(requestId.toString(), analysisRequest.inputdata(),
                analysisRequest.preprocessing(), analysisRequest.algorithm());
        String requestBody = JsonConverters.convertObjectToJsonString(requestWithId);

        logger.debug("Exaflow analysis request, body: " + requestBody);

        ExaflowAmqpClient.ExaflowReply reply = amqpClient.submit(requestId.toString(), requestBody, requireConsumer,
                logger);
        return new AnalysisResultDTO(reply.code(),
                convertResponseToAnalysisResult(logger, reply.code(), reply.body()));
    }

    static Object convertResponseToAnalysisResult(Logger logger, int code, String responseBody) {
        return switch (code) {
            case 200 -> new RawJson(responseBody);
            case 400, 413, 422, 460, 461, 462, 512, 513 -> convertExaflowResponseToAnalysisResult(responseBody);
            case 500 -> convertExaflowResponseToAnalysisResult(GENERIC_ERROR_MESSAGE);
            // Exaflow is at its concurrent-analysis limit; its own message names internal components,
            // so it goes to the log and the user gets a retry message.
            case 503 -> {
                logger.warn("Exaflow rejected the analysis as busy: " + responseBody);
                yield convertExaflowResponseToAnalysisResult(BUSY_ERROR_MESSAGE);
            }
            default -> handleUnexpectedResponseCode(logger, code);
        };
    }

    private static Map<String, Object> convertExaflowResponseToAnalysisResult(String resultBody) {
        return Map.of("data", resultBody, "type", "text/plain+error");
    }

    private static Object handleUnexpectedResponseCode(Logger logger, int code) {
        String errorMessage = "Exaflow execution responded with an unexpected status code: " + code;
        logger.error(errorMessage);
        throw new InternalServerError(errorMessage);
    }

    public record AnalysisResultDTO(int code, Object body) {
    }
}
