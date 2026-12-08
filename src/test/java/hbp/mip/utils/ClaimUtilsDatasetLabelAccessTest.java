package hbp.mip.utils;

import hbp.mip.datamodel.DataModelDTO;
import hbp.mip.datamodel.DatasetLabels;
import hbp.mip.utils.Exceptions.BadRequestException;
import hbp.mip.utils.Exceptions.UnauthorizedException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Dataset roles name the dataset LABEL; numeric codes are only resolved to a label, never granted on their own. */
class ClaimUtilsDatasetLabelAccessTest {

    private static final String MODEL = "dementia:0.1";
    private static final DatasetLabels LABELS = new DatasetLabels(Map.of(
            MODEL, Map.of("12", "EDSD", "13", "Adni Study"),
            "tbi:0.1", Map.of("12", "TBI Core")));

    private final Logger logger = new Logger("user", "test");
    private ClaimUtils claimUtils;

    @BeforeEach
    void setUp() {
        claimUtils = new ClaimUtils();
        ReflectionTestUtils.setField(claimUtils, "allDatasetsAllowedClaim", "research_dataset_all");
        ReflectionTestUtils.setField(claimUtils, "allAnalysesAllowedClaim", "research_experiment_all");
        ReflectionTestUtils.setField(claimUtils, "datasetClaimPrefix", "research_dataset_");
    }

    private static Authentication withRoles(String... roles) {
        return new UsernamePasswordAuthenticationToken("user", "n/a",
                java.util.Arrays.stream(roles).map(SimpleGrantedAuthority::new).toList());
    }

    private boolean allowed(Authentication user, String dataModel, String... datasets) {
        return claimUtils.hasAccessRightsOnDatasets(user, dataModel, List.of(datasets), () -> LABELS, logger);
    }

    private void validate(Authentication user, String dataModel, String... datasets) {
        claimUtils.validateAccessRightsOnDatasets(user, dataModel, List.of(datasets), () -> LABELS, logger);
    }

    @Test
    void numericCodeIsAllowedWithTheLabelRole() {
        assertThat(allowed(withRoles("research_dataset_edsd"), MODEL, "12")).isTrue();
        assertThatCode(() -> validate(withRoles("research_dataset_edsd"), MODEL, "12")).doesNotThrowAnyException();
    }

    @Test
    void numericCodeIsDeniedWithOnlyTheCodeRole() {
        assertThat(allowed(withRoles("research_dataset_12"), MODEL, "12")).isFalse();
        assertThatThrownBy(() -> validate(withRoles("research_dataset_12"), MODEL, "12"))
                .isInstanceOf(UnauthorizedException.class);
    }

    @Test
    void unknownCodeIsDeniedEvenWhenTheRoleExists() {
        assertThat(allowed(withRoles("research_dataset_99", "research_dataset_edsd"), MODEL, "99")).isFalse();
        assertThatThrownBy(() -> validate(withRoles("research_dataset_99"), MODEL, "99"))
                .isInstanceOf(UnauthorizedException.class);
    }

    @Test
    void unknownDataModelOrNoLabelsAtAllIsDenied() {
        assertThat(allowed(withRoles("research_dataset_edsd"), "other:1.0", "12")).isFalse();
        assertThat(allowed(withRoles("research_dataset_edsd"), null, "12")).isFalse();
        assertThat(claimUtils.hasAccessRightsOnDatasets(withRoles("research_dataset_edsd"), MODEL, List.of("12"),
                () -> DatasetLabels.NONE, logger)).isFalse();
    }

    @Test
    void codesAreResolvedInsideTheirOwnDataModel() {
        assertThat(allowed(withRoles("research_dataset_tbi core"), "tbi:0.1", "12")).isTrue();
        assertThat(allowed(withRoles("research_dataset_edsd"), "tbi:0.1", "12")).isFalse();
    }

    @Test
    void legacyTextCodeMatchingALabelIsAllowedIgnoringCase() {
        assertThat(allowed(withRoles("research_dataset_edsd"), MODEL, "edsd")).isTrue();
        assertThat(allowed(withRoles("research_dataset_edsd"), MODEL, "EDSD")).isTrue();
        assertThat(allowed(withRoles("research_dataset_other"), MODEL, "edsd")).isFalse();
    }

    @Test
    void legacyTextCodeMatchingNoLabelIsDenied() {
        assertThat(allowed(withRoles("research_dataset_oldname"), MODEL, "oldname")).isFalse();
        assertThatThrownBy(() -> validate(withRoles("research_dataset_oldname"), MODEL, "oldname"))
                .isInstanceOf(UnauthorizedException.class);
    }

    @Test
    void aCodeWithAMissingLabelIsDeniedInsteadOfInheritingAnotherDatasetsLabelRole() {
        DatasetLabels labels = new DatasetLabels(Map.of(MODEL, Map.of("12", " ", "13", "12")));

        assertThat(labels.labelsFor(MODEL, "12")).isEmpty();
        // Code 12 exists but carries no label; the label "12" belongs to code 13 and must not grant code 12.
        assertThat(claimUtils.hasAccessRightsOnDatasets(withRoles("research_dataset_12"), MODEL, List.of("12"),
                () -> labels, logger)).isFalse();
        // Code 13 still resolves to its own label.
        assertThat(claimUtils.hasAccessRightsOnDatasets(withRoles("research_dataset_12"), MODEL, List.of("13"),
                () -> labels, logger)).isTrue();
    }

    @Test
    void anUnversionedMetadataKeyIsTiedToTheRequestedVersionedModel() {
        DatasetLabels unversioned = new DatasetLabels(Map.of("dm", Map.of("12", "EDSD")));
        DatasetLabels versioned = new DatasetLabels(Map.of("dm:1", Map.of("12", "EDSD")));

        assertThat(claimUtils.hasAccessRightsOnDatasets(withRoles("research_dataset_edsd"), "dm:1", List.of("12"),
                () -> unversioned, logger)).isTrue();
        assertThat(claimUtils.hasAccessRightsOnDatasets(withRoles("research_dataset_edsd"), "dm", List.of("12"),
                () -> unversioned, logger)).isTrue();
        // A bare model name is ambiguous across versions, so a versioned entry never answers for it.
        assertThat(claimUtils.hasAccessRightsOnDatasets(withRoles("research_dataset_edsd"), "dm", List.of("12"),
                () -> versioned, logger)).isFalse();
    }

    @Test
    void aCodeThatIsAlsoALabelOfAnotherDatasetResolvesAsTheCode() {
        DatasetLabels labels = new DatasetLabels(Map.of(MODEL, Map.of("1", "Two", "2", "One")));

        assertThat(labels.labelsFor(MODEL, "1")).containsExactly("Two");
        assertThat(labels.labelsFor(MODEL, "one")).containsExactly("One");
    }

    @Test
    void anAmbiguousReferenceNeedsTheRoleOfEveryDatasetItCouldBe() {
        DatasetLabels labels = new DatasetLabels(Map.of(MODEL, Map.of("a", "First", "A", "Second")));

        assertThat(claimUtils.hasAccessRightsOnDatasets(withRoles("research_dataset_first"), MODEL, List.of("a"),
                () -> labels, logger)).isFalse();
        assertThat(claimUtils.hasAccessRightsOnDatasets(withRoles("research_dataset_first", "research_dataset_second"),
                MODEL, List.of("a"), () -> labels, logger)).isTrue();
    }

    @Test
    void labelRolesIgnoreCaseAndWhitespaceLikeCodeRolesDid() {
        assertThat(allowed(withRoles("RESEARCH_DATASET_ADNI STUDY"), MODEL, "13")).isTrue();
        assertThat(allowed(withRoles("research_dataset_adnistudy"), MODEL, "13")).isTrue();
        assertThat(allowed(withRoles(" research_dataset_Adni  Study "), MODEL, "13")).isTrue();
    }

    @Test
    void everyDatasetOfTheRequestNeedsItsRole() {
        assertThat(allowed(withRoles("research_dataset_edsd"), MODEL, "12", "13")).isFalse();
        assertThat(allowed(withRoles("research_dataset_edsd", "research_dataset_adni study"), MODEL, "12", "13"))
                .isTrue();
    }

    @Test
    void allDatasetsRoleNeedsNoLabelsAndNeverFetchesThem() {
        Authentication admin = withRoles("research_dataset_all");

        assertThatCode(() -> claimUtils.validateAccessRightsOnDatasets(admin, MODEL, List.of("99", "unknown"),
                () -> {
                    throw new AssertionError("labels must not be fetched");
                }, logger)).doesNotThrowAnyException();
        assertThat(claimUtils.hasAccessRightsOnDatasets(admin, "x", List.of("99"), () -> {
            throw new AssertionError("labels must not be fetched");
        }, logger)).isTrue();
        assertThat(claimUtils.usableDatasets(admin, () -> {
            throw new AssertionError("labels must not be fetched");
        }, logger)).isNull();
    }

    @Test
    void noDatasetsIsStillABadRequestOrNoAccess() {
        assertThatThrownBy(() -> claimUtils.validateAccessRightsOnDatasets(withRoles("research_dataset_all"), MODEL,
                List.of(), () -> LABELS, logger)).isInstanceOf(BadRequestException.class);
        assertThat(claimUtils.hasAccessRightsOnDatasets(withRoles("research_dataset_all"), MODEL, null,
                () -> LABELS, logger)).isFalse();
    }

    @Test
    void aRoleWithCommasCannotImpersonateAnother() {
        assertThat(allowed(withRoles("x,research_dataset_edsd"), MODEL, "12")).isFalse();
    }

    @Test
    void usableDatasetsListsCodesAndLabelsPerDataModelForTheLabelRolesHeld() {
        Map<String, List<String>> usable = claimUtils.usableDatasets(
                withRoles("research_dataset_edsd", "research_dataset_12"), () -> LABELS, logger);

        // Every known model is listed; tbi:0.1 stays with zero grants so the SQL tie cannot fall through.
        assertThat(usable).containsOnly(Map.entry(MODEL, List.of("12", "edsd")), Map.entry("tbi:0.1", List.of()));
    }

    @Test
    void anExactDataModelKeyWinsAndZeroGrantModelsAreStillListed() {
        DatasetLabels labels = new DatasetLabels(Map.of(
                "dm:1", Map.of("12", "First"),
                "dm", Map.of("13", "Second")));

        // The exact versioned key answers for "dm:1"; the unversioned key never does.
        assertThat(labels.labelsFor("dm:1", "12")).containsExactly("First");
        assertThat(labels.labelsFor("dm:1", "13")).isEmpty();
        assertThat(labels.labelsFor("dm", "13")).containsExactly("Second");

        // Grants exist only through "dm", but "dm:1" is still listed, empty, so the query-side
        // unversioned tie cannot fall through to the grants of another entry.
        Map<String, List<String>> usable = claimUtils.usableDatasets(
                withRoles("research_dataset_second"), () -> labels, logger);
        assertThat(usable).containsOnly(Map.entry("dm:1", List.of()), Map.entry("dm", List.of("13", "second")));
    }

    @Test
    void nonAsciiReferencesAreDeniedUnderTheAsciiOnlyRoleContract() {
        DatasetLabels labels = new DatasetLabels(Map.of(MODEL, Map.of("12", "İ")));

        // An ASCII reference resolves even to a non-ASCII label.
        assertThat(labels.labelsFor(MODEL, "12")).containsExactly("İ");
        // A non-ASCII reference is denied: Java and the SQL fold could disagree and overgrant.
        assertThat(labels.labelsFor(MODEL, "İ")).isEmpty();
    }

    @Test
    void dataModelsListOnlyDatasetsWhoseLabelRoleIsHeld() {
        DataModelDTO model = new DataModelDTO("dementia", "0.1", "Dementia", false, List.of(), List.of(),
                List.of(new DataModelDTO.EnumerationDTO("12", "EDSD"),
                        new DataModelDTO.EnumerationDTO("13", "Adni Study"),
                        new DataModelDTO.EnumerationDTO("14", null),
                        new DataModelDTO.EnumerationDTO("15", " ")),
                Map.of("12", List.of("age"), "13", List.of("age")));

        List<DataModelDTO> byLabel = claimUtils.getAuthorizedDataModels(logger,
                withRoles("research_dataset_edsd", "research_dataset_14", "research_dataset_15"), List.of(model));
        List<DataModelDTO> byCode = claimUtils.getAuthorizedDataModels(logger,
                withRoles("research_dataset_12", "research_dataset_13"), List.of(model));

        assertThat(byLabel).singleElement().satisfies(m -> {
            assertThat(m.datasets()).extracting(DataModelDTO.EnumerationDTO::code).containsExactly("12");
            assertThat(m.datasetsVariables()).containsOnlyKeys("12");
        });
        assertThat(byCode).isEmpty();
        assertThat(claimUtils.getAuthorizedDataModels(logger, withRoles("research_dataset_all"), List.of(model)))
                .containsExactly(model);
    }

    @Test
    void caseCollidingCodeWithoutALabelDeniesTheWholeReference() {
        DatasetLabels labels = new DatasetLabels(Map.of(MODEL, Map.of("a", "First", "A", " ")));

        // The reference matches the grantable code "a" AND the ungrantable code "A": nothing resolves.
        assertThat(labels.labelsFor(MODEL, "a")).isEmpty();
        assertThat(claimUtils.hasAccessRightsOnDatasets(withRoles("research_dataset_first"), MODEL, List.of("a"),
                () -> labels, logger)).isFalse();
        assertThatThrownBy(() -> claimUtils.validateAccessRightsOnDatasets(withRoles("research_dataset_first"),
                MODEL, List.of("a"), () -> labels, logger)).isInstanceOf(UnauthorizedException.class);
    }

    @Test
    void labelFoldingToNothingGrantsNoRole() {
        DatasetLabels labels = new DatasetLabels(Map.of(MODEL, Map.of("12", "+++")));

        // normalizeRole strips '+', so the claim of a "+++" label is the bare prefix — a role could
        // hold it; the guard denies the label instead of letting the fold grant it.
        assertThat(claimUtils.hasAccessRightsOnDatasets(withRoles("research_dataset_"), MODEL, List.of("12"),
                () -> labels, logger)).isFalse();
    }

    @Test
    void labelsCollidingAfterNormalizationGrantNoRole() {
        DatasetLabels labels = new DatasetLabels(Map.of(MODEL, Map.of("1", "Site+A", "2", "Site A")));

        // One role string would name both datasets; the fold is denied for every colliding label.
        Authentication user = withRoles("research_dataset_sitea");
        assertThat(claimUtils.hasAccessRightsOnDatasets(user, MODEL, List.of("1"), () -> labels, logger)).isFalse();
        assertThat(claimUtils.hasAccessRightsOnDatasets(user, MODEL, List.of("2"), () -> labels, logger)).isFalse();
    }

    @Test
    void datasetCdeEnumerationsAreFilteredToAuthorizedDatasets() {
        DataModelDTO.CommonDataElementDTO gender = cde("gender", "Gender", "binary", null);
        DataModelDTO.CommonDataElementDTO datasetCde = cde("dataset", "Dataset", "nominal",
                List.of(new DataModelDTO.EnumerationDTO("12", "EDSD"),
                        new DataModelDTO.EnumerationDTO("13", "Adni Study"),
                        new DataModelDTO.EnumerationDTO("14", "Hidden")));
        DataModelDTO model = new DataModelDTO("dementia", "0.1", "Dementia", false, List.of(gender, datasetCde),
                List.of(),
                List.of(new DataModelDTO.EnumerationDTO("12", "EDSD"),
                        new DataModelDTO.EnumerationDTO("13", "Adni Study"),
                        new DataModelDTO.EnumerationDTO("14", "Hidden")),
                Map.of("12", List.of("gender"), "13", List.of("gender"), "14", List.of("gender")));

        List<DataModelDTO> filtered = claimUtils.getAuthorizedDataModels(logger,
                withRoles("research_dataset_edsd"), List.of(model));

        assertThat(filtered).singleElement().satisfies(m -> {
            assertThat(m.datasets()).extracting(DataModelDTO.EnumerationDTO::code).containsExactly("12");
            // The dataset CDE enumerates every dataset; a restricted user sees only the granted ones.
            assertThat(m.variables()).filteredOn(v -> "dataset".equals(v.getCode())).singleElement()
                    .satisfies(censored -> assertThat(censored.getEnumerations())
                            .extracting(DataModelDTO.EnumerationDTO::code).containsExactly("12"));
            // Other CDEs pass through untouched.
            assertThat(m.variables()).filteredOn(v -> "gender".equals(v.getCode())).singleElement()
                    .isSameAs(gender);
        });
    }

    @Test
    void blankExcludedLabelStillDeniesAFoldedSiblingRole() {
        // U+2003 EM SPACE: blank per String.isBlank (excluded from the indexed label set) but not
        // matched by the ASCII-only \s of normalizeRole, so it survives into the role string.
        DataModelDTO model = new DataModelDTO("dementia", "0.1", "Dementia", false, List.of(), List.of(),
                List.of(new DataModelDTO.EnumerationDTO("12", "\u2003"),
                        new DataModelDTO.EnumerationDTO("13", "\u2003+")),
                Map.of());

        // The folded sibling shares the role of the blank-excluded label, so it must deny exactly
        // as the pre-index scan did — and the sibling itself stays grantable.
        List<DataModelDTO> filtered = claimUtils.getAuthorizedDataModels(logger,
                withRoles("research_dataset_\u2003"), List.of(model));

        assertThat(filtered).singleElement().satisfies(m ->
                assertThat(m.datasets()).extracting(DataModelDTO.EnumerationDTO::code).containsExactly("13"));
    }

    @Test
    void collidingLabelsAcrossDataModelsGrantNoRole() {
        DatasetLabels labels = new DatasetLabels(Map.of(
                "dm:1", Map.of("1", "Site+A"),
                "dm:2", Map.of("2", "Site A")));

        // Roles are federation-wide: a fold collision in another data model denies this one too.
        Authentication user = withRoles("research_dataset_sitea");
        assertThat(claimUtils.hasAccessRightsOnDatasets(user, "dm:1", List.of("1"), () -> labels, logger)).isFalse();
        assertThat(claimUtils.hasAccessRightsOnDatasets(user, "dm:2", List.of("2"), () -> labels, logger)).isFalse();
    }

    @Test
    void datasetCdeEnumerationsInsideGroupsAreFilteredToo() {
        DataModelDTO model = new DataModelDTO("dementia", "0.1", "Dementia", false, List.of(),
                List.of(new DataModelDTO.DataModelGroupDTO("g1", "Group",
                        List.of(cde("dataset", "Dataset", "nominal",
                                List.of(new DataModelDTO.EnumerationDTO("12", "EDSD"),
                                        new DataModelDTO.EnumerationDTO("13", "Adni Study")))),
                        List.of())),
                List.of(new DataModelDTO.EnumerationDTO("12", "EDSD"),
                        new DataModelDTO.EnumerationDTO("13", "Adni Study")),
                Map.of("12", List.of("age")));

        List<DataModelDTO> filtered = claimUtils.getAuthorizedDataModels(logger,
                withRoles("research_dataset_edsd"), List.of(model));

        assertThat(filtered).singleElement().satisfies(m -> {
            assertThat(m.datasets()).extracting(DataModelDTO.EnumerationDTO::code).containsExactly("12");
            assertThat(m.groups()).singleElement().satisfies(g ->
                    assertThat(g.variables()).singleElement().satisfies(censored ->
                            assertThat(censored.getEnumerations())
                                    .extracting(DataModelDTO.EnumerationDTO::code).containsExactly("12")));
        });
    }

    private static DataModelDTO.CommonDataElementDTO cde(String code, String label, String type,
            List<DataModelDTO.EnumerationDTO> enumerations) {
        DataModelDTO.CommonDataElementDTO cde = new DataModelDTO.CommonDataElementDTO();
        cde.setCode(code);
        cde.setLabel(label);
        cde.setType(type);
        cde.setEnumerations(enumerations);
        return cde;
    }
}
