package hbp.mip.datamodel;

import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The dataset codes of each data model with their labels, from the {@code dataset} CDE enumerations.
 * Dataset access is granted per label, so every access check starts by resolving what a stored or
 * requested dataset reference means here; an empty answer means the reference is unknown and is denied.
 */
public record DatasetLabels(Map<String, Map<String, String>> labelsByCodeByDataModel) {

    public static final DatasetLabels NONE = new DatasetLabels(Map.of());

    public DatasetLabels {
        labelsByCodeByDataModel = labelsByCodeByDataModel == null ? Map.of() : Map.copyOf(labelsByCodeByDataModel);
    }

    /**
     * The labels a dataset reference stands for in a data model; empty when it cannot be resolved.
     * A reference is a dataset code (compared case-insensitively) and a matching code decides: a code
     * without a usable label denies instead of inheriting the label role of another dataset — and when
     * a case-colliding sibling code also matched, the whole reference denies, because one meaning of
     * it is ungrantable. When no code matches, the reference may be a legacy text code kept by an
     * analysis saved before codes became numeric: it then has to equal a dataset label, ignoring case.
     * Several labels come back only when the reference is ambiguous, and callers then need the role of
     * every one of them. References are ASCII-only: folding non-ASCII differently in Java and in the
     * SQL comparison could let a listing grant what the detail check denies.
     */
    public Set<String> labelsFor(String dataModel, String reference) {
        Map<String, String> labelsByCode = labelsByCodeOf(dataModel);
        if (labelsByCode == null || reference == null || reference.isBlank() || !isAscii(reference)) {
            return Set.of();
        }
        String wanted = reference.toLowerCase(Locale.ROOT);

        Set<String> byCode = new HashSet<>();
        Set<String> byLabel = new HashSet<>();
        boolean[] codeMatched = {false};
        boolean[] unlabeledCodeMatched = {false};
        labelsByCode.forEach((code, label) -> {
            boolean usableLabel = label != null && !label.isBlank();
            if (code != null && code.toLowerCase(Locale.ROOT).equals(wanted)) {
                codeMatched[0] = true;
                if (usableLabel) {
                    byCode.add(label);
                } else {
                    unlabeledCodeMatched[0] = true;
                }
            }
            if (usableLabel && label.toLowerCase(Locale.ROOT).equals(wanted)) {
                byLabel.add(label);
            }
        });
        if (unlabeledCodeMatched[0]) {
            // A matched code without a usable label makes the reference unresolvable: denying beats
            // granting the label role of a case-colliding sibling code, e.g. {"a":"First","A":" "}.
            return Set.of();
        }
        return Collections.unmodifiableSet(codeMatched[0] ? byCode : byLabel);
    }

    /**
     * Every usable dataset label of the catalog, across all data models: dataset roles name labels
     * federation-wide, so role-collision detection compares a label against all of them, not just
     * the ones of a single data model.
     */
    public Set<String> allLabels() {
        Set<String> labels = new HashSet<>();
        labelsByCodeByDataModel.values().forEach(labelsByCode ->
                labelsByCode.values().forEach(label -> {
                    if (label != null && !label.isBlank()) {
                        labels.add(label);
                    }
                }));
        return Collections.unmodifiableSet(labels);
    }

    /**
     * The enumerations of a data model: the exact key, else the unversioned key the requested
     * versioned model is tied to — the same preference {@code DataModelService} uses when it lists
     * dataset enumerations. A bare model name matches nothing versioned: its versions are ambiguous.
     */
    private Map<String, String> labelsByCodeOf(String dataModel) {
        if (dataModel == null) {
            return null;
        }
        Map<String, String> labelsByCode = labelsByCodeByDataModel.get(dataModel);
        if (labelsByCode != null) {
            return labelsByCode;
        }
        int versionSeparator = dataModel.indexOf(':');
        return versionSeparator < 0 ? null : labelsByCodeByDataModel.get(dataModel.substring(0, versionSeparator));
    }

    private static boolean isAscii(String value) {
        return value.chars().allMatch(character -> character < 128);
    }

    public Set<String> dataModels() {
        return labelsByCodeByDataModel.keySet();
    }

    /** Every lowercase code and label of the data model: the references that can resolve in it. */
    public Set<String> references(String dataModel) {
        Set<String> references = new HashSet<>();
        labelsByCodeByDataModel.getOrDefault(dataModel, Map.of()).forEach((code, label) -> {
            if (code != null) {
                references.add(code.toLowerCase(Locale.ROOT));
            }
            if (label != null && !label.isBlank()) {
                references.add(label.toLowerCase(Locale.ROOT));
            }
        });
        return references;
    }

    static DatasetLabels fromEnumerations(Map<String, Map<String, String>> enumerationsByDataModel) {
        Map<String, Map<String, String>> result = new LinkedHashMap<>();
        enumerationsByDataModel.forEach((dataModel, enumerations) -> {
            if (dataModel != null && enumerations != null) {
                result.put(dataModel, enumerations);
            }
        });
        return new DatasetLabels(result);
    }
}
