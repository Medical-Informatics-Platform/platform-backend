package hbp.mip.datamodel;

import com.google.gson.reflect.TypeToken;
import hbp.mip.utils.Exceptions.InternalServerError;
import hbp.mip.utils.JsonConverters;
import hbp.mip.utils.Logger;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.lang.reflect.Type;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/**
 * Dataset codes and labels of every data model, read from Exaflow's CDE metadata and kept for a short
 * time. Access checks run per request and per listed analysis, and labels change rarely.
 */
@Service
public class DatasetLabelService {

    private static final Type CDES_METADATA_TYPE =
            new TypeToken<Map<String, Map<String, DataModelService.CDEMetadata>>>() {
            }.getType();

    /**
     * Bounded so an unresponsive Exaflow cannot hold the refresh lock, and with it every access check,
     * indefinitely: the read timeout bounds inactivity, the deadline bounds a trickling whole response
     * (headers included), redirects are not followed so a chain cannot multiply the waits, and the
     * size cap keeps a broken answer from eating the heap. Residual: a peer trickling header bytes
     * within the read timeout can still delay getResponseCode(); a guaranteed header-phase bound
     * needs watchdog-driven cancellation, deferred for this trusted first-party peer.
     */
    private static final int CONNECT_TIMEOUT_MILLIS = 5_000;
    private static final int READ_TIMEOUT_MILLIS = 5_000;
    private static final long RESPONSE_DEADLINE_NANOS = Duration.ofSeconds(15).toNanos();
    /** The CDE metadata of a federation is far below this; it is a runaway-answer cap, not a limit. */
    private static final int MAX_RESPONSE_CHARS = 5_000_000;
    /** Failed refreshes are shared for a short cooldown: queued callers fail fast instead of retrying one by one. */
    private static final long RETRY_COOLDOWN_NANOS = Duration.ofSeconds(5).toNanos();

    private final String cdesMetadataUrl;
    private final Duration ttl;

    private DatasetLabels cached = DatasetLabels.NONE;
    private long cachedAtNanos;
    private boolean hasCache;
    private boolean hasFailed;
    private long lastFailureNanos;

    public DatasetLabelService(
            @Value("${services.exaflow.cdesMetadataUrl}") String cdesMetadataUrl,
            @Value("${authentication.dataset_labels_cache_ttl:60s}") Duration ttl) {
        this.cdesMetadataUrl = cdesMetadataUrl;
        this.ttl = ttl;
    }

    /**
     * @throws InternalServerError when the metadata cannot be fetched and there is no fresh copy.
     * Synchronized so one refresh serves every waiter; only a successful (HTTP 200) fetch is cached,
     * so an outage denies until Exaflow answers again instead of caching an empty grant map, and a
     * failed refresh is shared for {@link #RETRY_COOLDOWN_NANOS} so queued callers fail fast.
     */
    public synchronized DatasetLabels get(Logger logger) {
        long now = System.nanoTime();
        if (hasCache && now - cachedAtNanos < ttl.toNanos()) {
            return cached;
        }
        if (hasFailed && now - lastFailureNanos < RETRY_COOLDOWN_NANOS) {
            throw new InternalServerError("Could not fetch the dataset labels.");
        }
        try {
            String body = fetchBody();
            // A blank or JSON-null answer is not a catalog: refuse to cache it as an empty grant map.
            if (body == null || body.isBlank() || "null".equals(body.strip())) {
                throw new IOException("Exaflow answered 200 without dataset metadata.");
            }
            DatasetLabels fetched = parse(body);
            cached = fetched;
            // The TTL starts when the catalog is in hand, not when the refresh began.
            cachedAtNanos = System.nanoTime();
            hasCache = true;
            hasFailed = false;
            return fetched;
        } catch (Exception e) {
            hasCache = false;
            hasFailed = true;
            lastFailureNanos = System.nanoTime();
            logger.error("Could not fetch the dataset labels from exaflow: " + e.getMessage());
            throw new InternalServerError("Could not fetch the dataset labels.");
        }
    }

    String fetchBody() throws IOException {
        HttpURLConnection connection =
                (HttpURLConnection) new URL(cdesMetadataUrl).openConnection();
        connection.setConnectTimeout(CONNECT_TIMEOUT_MILLIS);
        connection.setReadTimeout(READ_TIMEOUT_MILLIS);
        // A redirect chain would multiply the connect/read timeouts — and the lock hold — per hop.
        connection.setInstanceFollowRedirects(false);
        // The deadline covers the whole response, headers included: it is checked once the status
        // line and headers have arrived and again per body chunk.
        long startedAt = System.nanoTime();
        try {
            int status = connection.getResponseCode();
            if (System.nanoTime() - startedAt > RESPONSE_DEADLINE_NANOS) {
                throw new IOException("The dataset-label fetch exceeded its whole-response deadline.");
            }
            if (status != 200) {
                // An error answer is not metadata: fail without caching so the next request retries.
                throw new IOException("Exaflow answered " + status + " for the dataset labels.");
            }
            StringBuilder response = new StringBuilder();
            char[] chunk = new char[8192];
            try (BufferedReader in = new BufferedReader(
                    new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8))) {
                int read;
                // read(char[]) returns as soon as data arrives, so the deadline also bounds a single-line
                // JSON body trickling under the read timeout; the difference form stays wrap-safe.
                while ((read = in.read(chunk)) != -1) {
                    if (System.nanoTime() - startedAt > RESPONSE_DEADLINE_NANOS) {
                        throw new IOException("The dataset-label fetch exceeded its whole-response deadline.");
                    }
                    if (response.length() + read > MAX_RESPONSE_CHARS) {
                        throw new IOException("The dataset-label response exceeded its size cap.");
                    }
                    response.append(chunk, 0, read);
                }
            }
            return response.toString();
        } finally {
            connection.disconnect();
        }
    }

    static DatasetLabels parse(String json) {
        Map<String, Map<String, DataModelService.CDEMetadata>> cdes =
                JsonConverters.convertJsonStringToObject(json, CDES_METADATA_TYPE);
        Map<String, Map<String, String>> enumerations = new HashMap<>();
        if (cdes != null) {
            cdes.forEach((dataModel, cdesOfModel) -> {
                if (cdesOfModel == null || !cdesOfModel.containsKey("dataset")) {
                    return;
                }
                DataModelService.CDEMetadata dataset = cdesOfModel.get("dataset");
                // Known models stay in the map even without usable enumerations (DataModelService lists
                // them with an empty dataset list), so usableDatasets can answer for them explicitly.
                enumerations.put(dataModel, dataset == null || dataset.enumerations() == null
                        ? Map.of() : dataset.enumerations());
            });
        }
        return DatasetLabels.fromEnumerations(enumerations);
    }
}
