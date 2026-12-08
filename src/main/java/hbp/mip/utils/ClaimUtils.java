package hbp.mip.utils;

import hbp.mip.datamodel.DataModelDTO;
import hbp.mip.datamodel.DatasetLabels;
import hbp.mip.utils.Exceptions.BadRequestException;
import hbp.mip.utils.Exceptions.UnauthorizedException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;

@Component
public class ClaimUtils {

    @Value("${authentication.all_datasets_allowed_claim}")
    private String allDatasetsAllowedClaim;

    @Value("${authentication.all_analyses_allowed_claim}")
    private String allAnalysesAllowedClaim;

    @Value("${authentication.dataset_claim_prefix}")
    private String datasetClaimPrefix;

    /**
     * The role that grants a dataset: the prefix and the dataset LABEL. Codes are numeric and carry no
     * meaning for administrators, so roles name the readable label (for example research_dataset_edsd).
     */
    private String getDatasetClaim(String datasetLabel) {
        return datasetClaimPrefix + datasetLabel;
    }

    /** Roles compare in lowercase with whitespace, '+', '[' and ']' removed; a label is held to the same rule. */
    private static String normalizeRole(String role) {
        return role.toLowerCase(Locale.ROOT).replaceAll("[\\s+\\]\\[]", "");
    }

    private static boolean hasRoleAccess(List<String> authorities, String role, Logger logger) {
        String wanted = normalizeRole(role);
        boolean granted = authorities.stream().anyMatch(authority -> normalizeRole(authority).equals(wanted));
        logger.debug("Role " + wanted + (granted ? " granted." : " not granted."));
        return granted;
    }

    private static ArrayList<String> getAuthorityRoles(Authentication authentication) {
        return (ArrayList<String>) authentication.getAuthorities().stream()
                .map(Object::toString)
                .collect(Collectors.toList());
    }

    /**
     * True when the user holds the role of every label the dataset reference stands for. A reference
     * that resolves to no label is never allowed: nothing says which role would grant it.
     */
    private boolean mayUseDataset(List<String> authorities, String dataModel, String dataset, DatasetLabels labels,
                                  Map<String, Set<String>> rolesByNormalized, Logger logger) {
        Set<String> datasetLabels = labels.labelsFor(dataModel, dataset);
        if (datasetLabels.isEmpty()) {
            logger.warn("Dataset " + dataset + " is not known in data model " + dataModel + ": access denied.");
            return false;
        }
        return datasetLabels.stream()
                .allMatch(label -> isGrantableLabel(label, rolesByNormalized, logger)
                        && hasRoleAccess(authorities, getDatasetClaim(label), logger));
    }

    /**
     * A dataset label can only grant a role when that role is unambiguous. The normalization that keeps
     * Keycloak roles comparable (whitespace, '+', '[', ']' removed — kept for backward compatibility)
     * can fold distinct labels together, so a label is denied when its normalized form is empty, when
     * prefix+label impersonates the all-datasets claim (a label of "all" would), or when ANY OTHER
     * dataset label of the federation folds to the same role ("Site+A" and "Site A" would — roles are
     * federation-wide, so the comparison spans every data model). Denying the fold beats granting two
     * datasets with one role. The collision check reads the normalized-role index built once per
     * catalog snapshot, so it stays constant-time per label.
     */
    private boolean isGrantableLabel(String label, Map<String, Set<String>> rolesByNormalized, Logger logger) {
        if (label == null || normalizeRole(label).isEmpty()) {
            logger.warn("Dataset label " + label + " grants no role: access denied.");
            return false;
        }
        String normalizedRole = normalizeRole(getDatasetClaim(label));
        if (normalizedRole.equals(normalizeRole(allDatasetsAllowedClaim))) {
            logger.warn("Dataset label " + label + " impersonates the all-datasets role: access denied.");
            return false;
        }
        Set<String> folding = rolesByNormalized.get(normalizedRole);
        // A bucket WITHOUT the label means the label itself was excluded from the indexed set — blank
        // per String.isBlank yet surviving normalization, e.g. a U+2003 EM SPACE label — so a sibling
        // folding to the same role must still deny it, exactly as the pre-index scan did.
        if (folding != null && (folding.size() > 1 || !folding.contains(label))) {
            logger.warn("Dataset label " + label
                    + " collides with another dataset after normalization: access denied.");
            return false;
        }
        return true;
    }

    /**
     * The distinct labels grouped by the normalized role they would grant: a bucket larger than one
     * is a collision the guards deny. Built once per catalog snapshot so the collision check stays
     * constant-time per label instead of rescanning the federation's labels per reference.
     */
    private Map<String, Set<String>> normalizedRolesByLabel(Collection<String> labels) {
        Map<String, Set<String>> byRole = new HashMap<>();
        for (String label : labels) {
            if (label != null && !normalizeRole(label).isEmpty()) {
                byRole.computeIfAbsent(normalizeRole(getDatasetClaim(label)), role -> new HashSet<>()).add(label);
            }
        }
        return byRole;
    }

    /**
     * Refuses the request unless the user may use every dataset of the data model. Datasets are the
     * codes sent by the UI, or the legacy text codes of analyses saved before codes were numeric;
     * the labels are only fetched when the all-datasets role does not already cover them.
     */
    public void validateAccessRightsOnDatasets(Authentication authentication, String dataModel,
                                               List<String> analysisDatasets, Supplier<DatasetLabels> labels,
                                               Logger logger) {
        if (analysisDatasets == null || analysisDatasets.isEmpty()) {
            String errorMessage = "At least one dataset must be provided.";
            logger.warn(errorMessage);
            throw new BadRequestException(errorMessage);
        }

        ArrayList<String> authorities = getAuthorityRoles(authentication);

        if (!hasRoleAccess(authorities, allDatasetsAllowedClaim, logger)) {
            DatasetLabels datasetLabels = labels.get();
            Map<String, Set<String>> rolesByNormalized = normalizedRolesByLabel(datasetLabels.allLabels());
            for (String dataset : analysisDatasets) {
                if (!mayUseDataset(authorities, dataModel, dataset, datasetLabels, rolesByNormalized, logger)) {
                    logger.warn("You are not allowed to use dataset: " + dataset);
                    throw new UnauthorizedException("You are not authorized to use these datasets.");
                }
            }
            logger.debug("User is authorized to use the datasets: " + analysisDatasets);
        }
    }

    /** True when the user may use every one of the datasets. No datasets named: false, nothing proves access. */
    public boolean hasAccessRightsOnDatasets(Authentication authentication, String dataModel, List<String> datasets,
                                             Supplier<DatasetLabels> labels, Logger logger) {
        if (datasets == null || datasets.isEmpty()) {
            return false;
        }
        ArrayList<String> authorities = getAuthorityRoles(authentication);
        if (hasRoleAccess(authorities, allDatasetsAllowedClaim, logger)) {
            return true;
        }
        DatasetLabels datasetLabels = labels.get();
        Map<String, Set<String>> rolesByNormalized = normalizedRolesByLabel(datasetLabels.allLabels());
        return datasets.stream()
                .allMatch(dataset -> mayUseDataset(authorities, dataModel, dataset, datasetLabels, rolesByNormalized, logger));
    }

    /**
     * Per data model, the lowercase dataset references (codes and labels) the user may use; null when the
     * all-datasets role covers every dataset. Same rule as {@link #hasAccessRightsOnDatasets}, so a
     * listing and a single read agree. Every known data model gets an entry: one with zero grants is
     * empty, so the query-side unversioned tie can never fall through to a key the exact key answered for.
     */
    public Map<String, List<String>> usableDatasets(Authentication authentication, Supplier<DatasetLabels> labels,
                                                    Logger logger) {
        ArrayList<String> authorities = getAuthorityRoles(authentication);
        if (hasRoleAccess(authorities, allDatasetsAllowedClaim, logger)) {
            return null;
        }
        DatasetLabels datasetLabels = labels.get();
        // One index for the whole listing: the collision check is constant-time per reference.
        Map<String, Set<String>> rolesByNormalized = normalizedRolesByLabel(datasetLabels.allLabels());
        Map<String, List<String>> usable = new HashMap<>();
        for (String dataModel : datasetLabels.dataModels()) {
            List<String> references = datasetLabels.references(dataModel).stream()
                    .filter(reference -> mayUseDataset(authorities, dataModel, reference, datasetLabels, rolesByNormalized, logger))
                    .sorted()
                    .toList();
            usable.put(dataModel, references);
        }
        return usable;
    }

    public boolean validateAccessRightsOnALLAnalyses(Authentication authentication, Logger logger) {
        ArrayList<String> authorities = getAuthorityRoles(authentication);
        return hasRoleAccess(authorities, allAnalysesAllowedClaim, logger);
    }

    public List<DataModelDTO> getAuthorizedDataModels(Logger logger, Authentication authentication,
                                                      List<DataModelDTO> allDataModels) {
        ArrayList<String> authorities = getAuthorityRoles(authentication);

        if (hasRoleAccess(authorities, allDatasetsAllowedClaim, logger)) {
            return allDataModels;
        }

        // Dataset roles are federation-wide: collision detection compares a label against every
        // dataset label of every model, not just the one being filtered.
        Set<String> allDatasetLabels = allDataModels.stream()
                .filter(model -> model.datasets() != null)
                .flatMap(model -> model.datasets().stream())
                .filter(dataset -> dataset != null)
                .map(DataModelDTO.EnumerationDTO::label)
                .filter(label -> label != null && !label.isBlank())
                .collect(Collectors.toSet());
        Map<String, Set<String>> rolesByNormalized = normalizedRolesByLabel(allDatasetLabels);

        List<DataModelDTO> userDataModels = new ArrayList<>();
        for (DataModelDTO curDataModel : allDataModels) {
            List<DataModelDTO.EnumerationDTO> dataModelDatasets = curDataModel.datasets();
            if (dataModelDatasets == null || dataModelDatasets.isEmpty()) {
                continue;
            }

            List<DataModelDTO.EnumerationDTO> userDataModelDatasets = new ArrayList<>();
            Map<String, List<String>> filteredDatasetVariables = new HashMap<>();
            Map<String, List<String>> originalDatasetVariables = curDataModel.datasetsVariables();

            for (DataModelDTO.EnumerationDTO dataset : dataModelDatasets) {
                // The role names the dataset label; a label that grants no unambiguous role cannot be granted.
                if (!isGrantableLabel(dataset.label(), rolesByNormalized, logger)
                        || !hasRoleAccess(authorities, getDatasetClaim(dataset.label()), logger)) {
                    continue;
                }

                userDataModelDatasets.add(dataset);
                // Unknown variables (null or []) are omitted, same rule as DataModelService.
                List<String> variables = originalDatasetVariables == null ? null : originalDatasetVariables.get(dataset.code());
                if (variables != null && !variables.isEmpty()) {
                    filteredDatasetVariables.put(dataset.code(), variables);
                }
            }

            if (userDataModelDatasets.isEmpty()) {
                continue;
            }

            List<DataModelDTO.EnumerationDTO> safeDatasets = Collections.unmodifiableList(new ArrayList<>(userDataModelDatasets));
            Map<String, List<String>> userDatasetsVariables = filteredDatasetVariables.isEmpty()
                    ? Collections.emptyMap()
                    : Collections.unmodifiableMap(filteredDatasetVariables);
            // The dataset CDE enumerates every dataset of the federation; a restricted user must only
            // see the datasets they may use, at any nesting level.
            Set<String> authorizedCodes = userDataModelDatasets.stream()
                    .map(DataModelDTO.EnumerationDTO::code)
                    .filter(code -> code != null)
                    .collect(Collectors.toSet());
            List<DataModelDTO.CommonDataElementDTO> authorizedVariables =
                    withAuthorizedVariables(curDataModel.variables(), authorizedCodes);
            List<DataModelDTO.DataModelGroupDTO> authorizedGroups =
                    withAuthorizedGroups(curDataModel.groups(), authorizedCodes);

            DataModelDTO userDataModel = new DataModelDTO(
                    curDataModel.code(),
                    curDataModel.version(),
                    curDataModel.label(),
                    curDataModel.longitudinal(),
                    authorizedVariables,
                    authorizedGroups,
                    safeDatasets,
                    userDatasetsVariables
            );
            userDataModels.add(userDataModel);
        }
        return userDataModels;
    }

    /** The variables with the dataset CDE's enumerations restricted, at the root level. */
    private static List<DataModelDTO.CommonDataElementDTO> withAuthorizedVariables(
            List<DataModelDTO.CommonDataElementDTO> variables, Set<String> authorizedCodes) {
        if (variables == null) {
            return null;
        }
        return variables.stream()
                .map(variable -> variable != null && "dataset".equals(variable.getCode())
                        ? withAuthorizedEnumerations(variable, authorizedCodes)
                        : variable)
                .toList();
    }

    /** The groups with their variables and nested groups filtered like the root level. */
    private static List<DataModelDTO.DataModelGroupDTO> withAuthorizedGroups(
            List<DataModelDTO.DataModelGroupDTO> groups, Set<String> authorizedCodes) {
        if (groups == null) {
            return null;
        }
        return groups.stream()
                .map(group -> group == null ? null : new DataModelDTO.DataModelGroupDTO(
                        group.code(),
                        group.label(),
                        withAuthorizedVariables(group.variables(), authorizedCodes),
                        withAuthorizedGroups(group.groups(), authorizedCodes)))
                .toList();
    }

    /** A copy of a CDE whose enumerations are restricted to the dataset codes the user may use. */
    private static DataModelDTO.CommonDataElementDTO withAuthorizedEnumerations(
            DataModelDTO.CommonDataElementDTO variable, Set<String> authorizedCodes) {
        DataModelDTO.CommonDataElementDTO copy = new DataModelDTO.CommonDataElementDTO();
        copy.setCode(variable.getCode());
        copy.setLabel(variable.getLabel());
        copy.setDescription(variable.getDescription());
        copy.setEnumerations(variable.getEnumerations() == null ? null
                : variable.getEnumerations().stream()
                        .filter(enumeration -> enumeration != null && authorizedCodes.contains(enumeration.code()))
                        .toList());
        copy.setMinValue(variable.getMinValue());
        copy.setMaxValue(variable.getMaxValue());
        copy.setType(variable.getType());
        copy.setMethodology(variable.getMethodology());
        copy.setUnits(variable.getUnits());
        return copy;
    }
}
