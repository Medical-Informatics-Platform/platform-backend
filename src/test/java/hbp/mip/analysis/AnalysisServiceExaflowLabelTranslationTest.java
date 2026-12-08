package hbp.mip.analysis;

import hbp.mip.algorithm.AnalysisRequestDTO;
import hbp.mip.algorithm.AnalysisExecutionService;
import hbp.mip.datamodel.DatasetLabelService;
import hbp.mip.datamodel.DatasetLabels;
import hbp.mip.user.ActiveUserService;
import hbp.mip.user.UserDTO;
import hbp.mip.utils.ClaimUtils;
import hbp.mip.utils.Exceptions.BadRequestException;
import hbp.mip.utils.Exceptions.InternalServerError;
import hbp.mip.utils.Exceptions.UnauthorizedException;
import hbp.mip.utils.Logger;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Exaflow executes datasets by label while requests name them by (numeric) code: authorization runs
 * first against one catalog snapshot (an inaccessible reference is refused uniformly, unknown or
 * forbidden alike), then the run/preview path submits the label copy and keeps the original
 * references for storage and display. The all-datasets role skips authorization, so its unknown or
 * ambiguous references are refused by the translation as bad requests.
 */
@ExtendWith(MockitoExtension.class)
class AnalysisServiceExaflowLabelTranslationTest {

    private static final UserDTO USER = new UserDTO("user", "User", "user@example.org", "subject", true);
    private static final DatasetLabels LABELS =
            new DatasetLabels(Map.of("dm:1", Map.of("12", "EDSD", "13", "PPMI")));

    @Mock
    private ActiveUserService activeUserService;

    @Mock
    private AnalysisRepository analysisRepository;

    @Mock
    private AnalysisRunRepository analysisRunRepository;

    @Mock
    private AnalysisExecutionService analysisExecutionService;

    @Mock
    private DatasetLabelService datasetLabelService;

    private final Logger logger = new Logger("user", "test");

    private ClaimUtils claimUtils;
    private AnalysisService analysisService;

    @BeforeEach
    void setUp() {
        claimUtils = new ClaimUtils();
        ReflectionTestUtils.setField(claimUtils, "allDatasetsAllowedClaim", "research_dataset_all");
        ReflectionTestUtils.setField(claimUtils, "allAnalysesAllowedClaim", "research_experiment_all");
        ReflectionTestUtils.setField(claimUtils, "datasetClaimPrefix", "research_dataset_");
        // Lenient: the ambiguous and outage tests re-stub this to exercise their own paths.
        lenient().when(datasetLabelService.get(any())).thenReturn(LABELS);
        analysisService = new AnalysisService(activeUserService, claimUtils, analysisRepository,
                analysisRunRepository, analysisExecutionService, datasetLabelService, true, "9.0.0",
                Duration.ofHours(24));
    }

    @Test
    void runSubmitsTheResolvedLabelsAndKeepsTheOriginalRequestForStorage() {
        var execution = sampleExecution();
        when(analysisExecutionService.runAnalysis(any(UUID.class), any(AnalysisRequestDTO.class), any(Logger.class)))
                .thenReturn(new AnalysisExecutionService.AnalysisResultDTO(200, Map.of("ok", true)));

        var response = analysisService.runAnalysis(user("research_dataset_all"), USER, execution, logger);

        ArgumentCaptor<AnalysisRequestDTO> submitted = ArgumentCaptor.forClass(AnalysisRequestDTO.class);
        verify(analysisExecutionService).runAnalysis(any(UUID.class), submitted.capture(), any(Logger.class));
        assertThat(submitted.getValue().inputdata().datasets()).containsExactly("EDSD");
        assertThat(submitted.getValue().inputdata().validation_datasets()).containsExactly("PPMI");
        assertThat(submitted.getValue().inputdata().data_model()).isEqualTo("dm:1");
        assertThat(submitted.getValue().inputdata().variables()).containsExactly("age");
        assertThat(submitted.getValue().algorithm()).isEqualTo(execution.analysisRequest().algorithm());

        // The caller sees the request it sent; the kept run stores it too, not the translated copy.
        assertThat(response.analysisRequest()).isEqualTo(execution.analysisRequest());
        ArgumentCaptor<AnalysisRunDAO> kept = ArgumentCaptor.forClass(AnalysisRunDAO.class);
        verify(analysisRunRepository).save(kept.capture());
        assertThat(kept.getValue().getAnalysisRequest())
                .contains("\"12\"")
                .doesNotContain("EDSD");
    }

    @Test
    void previewSubmitsTheResolvedLabels() {
        var execution = sampleExecution();
        when(analysisExecutionService.previewAnalysis(any(UUID.class), any(AnalysisRequestDTO.class), any(Logger.class)))
                .thenReturn(new AnalysisExecutionService.AnalysisResultDTO(200, Map.of("ok", true)));

        analysisService.previewAnalysis(user("research_dataset_all"), execution, logger);

        ArgumentCaptor<AnalysisRequestDTO> submitted = ArgumentCaptor.forClass(AnalysisRequestDTO.class);
        verify(analysisExecutionService).previewAnalysis(any(UUID.class), submitted.capture(), any(Logger.class));
        assertThat(submitted.getValue().inputdata().datasets()).containsExactly("EDSD");
        assertThat(submitted.getValue().inputdata().validation_datasets()).containsExactly("PPMI");
    }

    @Test
    void scopedUsersGetOneUniformDenialForUnknownAndForbiddenReferences() {
        // Unknown reference and known-but-forbidden reference answer alike: no dataset-existence
        // oracle for scoped users.
        assertThatThrownBy(() -> analysisService.runAnalysis(user("research_dataset_other"), USER,
                sampleExecutionWithDatasets(List.of("99")), logger))
                .isInstanceOf(UnauthorizedException.class);
        assertThatThrownBy(() -> analysisService.runAnalysis(user("research_dataset_other"), USER,
                sampleExecutionWithDatasets(List.of("12")), logger))
                .isInstanceOf(UnauthorizedException.class);
        verifyNoInteractions(analysisExecutionService);
    }

    @Test
    void wildcardUserUnknownReferenceIsRefusedAsBadRequest() {
        // The all-datasets role skips authorization, so the translation refuses the reference:
        // nothing leaks, because this role sees the whole catalog anyway.
        assertThatThrownBy(() -> analysisService.runAnalysis(user("research_dataset_all"), USER,
                sampleExecutionWithDatasets(List.of("99")), logger))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("99");
        verifyNoInteractions(analysisExecutionService);
    }

    @Test
    void ambiguousDatasetReferenceIsRefused() {
        when(datasetLabelService.get(any())).thenReturn(
                new DatasetLabels(Map.of("dm:1", Map.of("a", "First", "A", "Second"))));
        AnalysisRequestDTO ambiguous = new AnalysisRequestDTO(null,
                new AnalysisRequestDTO.AnalysisInputDataDTO("dm:1", List.of("a"), null, null, List.of("age")),
                null,
                new AnalysisRequestDTO.AnalysisAlgorithmDTO("histogram", null, List.of("age"), Map.of()));

        assertThatThrownBy(() -> analysisService.runAnalysis(user("research_dataset_all"), USER,
                new AnalysisExecutionDTO("test analysis", ambiguous), logger))
                .isInstanceOf(BadRequestException.class)
                .hasMessageContaining("a");
        verifyNoInteractions(analysisExecutionService);
    }

    @Test
    void labelOutageFailsTheRunInsteadOfSubmittingUntranslated() {
        when(datasetLabelService.get(any())).thenThrow(new InternalServerError("Could not fetch the dataset labels."));

        assertThatThrownBy(() -> analysisService.previewAnalysis(user("research_dataset_all"),
                sampleExecution(), logger))
                .isInstanceOf(InternalServerError.class);
        verifyNoInteractions(analysisExecutionService);
    }

    private static Authentication user(String... authorities) {
        return new TestingAuthenticationToken("user", "n/a", authorities);
    }

    private AnalysisExecutionDTO sampleExecutionWithDatasets(List<String> datasets) {
        var analysisRequest = new AnalysisRequestDTO(
                null,
                new AnalysisRequestDTO.AnalysisInputDataDTO("dm:1", datasets, List.of("13"), null, List.of("age")),
                null,
                new AnalysisRequestDTO.AnalysisAlgorithmDTO("histogram", null, List.of("age"), Map.of()));
        return new AnalysisExecutionDTO("test analysis", analysisRequest);
    }

    private AnalysisExecutionDTO sampleExecution() {
        return sampleExecutionWithDatasets(List.of("12"));
    }
}