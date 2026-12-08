-- Dataset access now depends on the dataset label, and a dataset code means something only inside its data model.
-- allowed is a JSON object from data model (inputdata.data_model) to the array of lowercase dataset codes and labels
-- the user may use (ClaimUtils.usableDatasets). Labels are included because analyses saved before codes became
-- numeric name their datasets by the old text code, which has to equal a label, ignoring case.
-- The data model key may be the unversioned code when /cdes_metadata keys models without a version: the requested
-- "dm:1" is then tied to an allowed key "dm" (the same preference DataModelService uses when it lists enumerations);
-- a bare model name is never tied to a versioned entry, because its versions are ambiguous.
-- Same rule as ClaimUtils.hasAccessRightsOnDatasets: no datasets, no data model, a data model with nothing allowed,
-- or an analysis that is not valid JSON proves no access. lower(... COLLATE "C") folds ASCII only, the rule Java
-- applies (Locale.ROOT) and the ASCII-only reference contract of DatasetLabels; under a database collation such as
-- Turkish, İ folds differently there and here, which could let a listing grant what the detail check denies.
-- A distinct name keeps the V6 analysis_datasets_readable answering for backend instances that have not upgraded
-- yet (and for a rollback); a later migration can drop it once the rollout is complete.
CREATE FUNCTION analysis_datasets_readable_by_data_model(analysis_request TEXT, allowed TEXT) RETURNS BOOLEAN AS $$
DECLARE
    input JSONB;
    validation JSONB;
    allowed_for_model JSONB;
BEGIN
    input := analysis_request::jsonb -> 'inputdata';
    IF jsonb_typeof(input -> 'datasets') IS DISTINCT FROM 'array' OR jsonb_array_length(input -> 'datasets') = 0 THEN
        RETURN FALSE;
    END IF;

    validation := COALESCE(NULLIF(input -> 'validation_datasets', 'null'::jsonb), '[]'::jsonb);
    IF jsonb_typeof(validation) <> 'array' THEN
        RETURN FALSE;
    END IF;

    IF jsonb_typeof(input -> 'data_model') IS DISTINCT FROM 'string' THEN
        RETURN FALSE;
    END IF;
    allowed_for_model := allowed::jsonb -> (input ->> 'data_model');
    IF jsonb_typeof(allowed_for_model) IS DISTINCT FROM 'array' THEN
        allowed_for_model := allowed::jsonb -> split_part(input ->> 'data_model', ':', 1);
    END IF;
    IF jsonb_typeof(allowed_for_model) IS DISTINCT FROM 'array' THEN
        RETURN FALSE;
    END IF;

    RETURN NOT EXISTS (
        SELECT 1
        FROM jsonb_array_elements_text((input -> 'datasets') || validation) AS dataset
        WHERE (allowed_for_model ? lower(dataset COLLATE "C")) IS NOT TRUE);
EXCEPTION
    WHEN data_exception THEN
        RETURN FALSE;
END;
$$ LANGUAGE plpgsql STABLE;