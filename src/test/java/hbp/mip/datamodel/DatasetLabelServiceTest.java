package hbp.mip.datamodel;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DatasetLabelServiceTest {

    @Test
    void readsTheDatasetEnumerationLabelsOfEveryDataModel() {
        DatasetLabels labels = DatasetLabelService.parse("""
                {"dementia:0.1": {"dataset": {"code": "dataset", "type": "nominal",
                                  "enumerations": {"12": "EDSD", "13": "PPMI"}},
                                  "age": {"code": "age", "type": "continuous", "enumerations": null}},
                 "tbi:0.1": {"dataset": {"code": "dataset", "enumerations": null}},
                 "nulldataset:0.1": {"dataset": null},
                 "empty:0.1": {"age": {"code": "age"}}}
                """);

        assertThat(labels.labelsFor("dementia:0.1", "12")).containsExactly("EDSD");
        assertThat(labels.labelsFor("dementia:0.1", "ppmi")).containsExactly("PPMI");
        assertThat(labels.labelsFor("tbi:0.1", "12")).isEmpty();
        assertThat(labels.labelsFor("nulldataset:0.1", "12")).isEmpty();
        assertThat(labels.labelsFor("empty:0.1", "12")).isEmpty();
        assertThat(labels.labelsFor("missing:0.1", "12")).isEmpty();
        // A model whose dataset CDE is null still stays known, as DataModelService lists it.
        assertThat(labels.dataModels()).contains("nulldataset:0.1");
    }

    @Test
    void anEmptyOrBlankResponseResolvesNothing() {
        assertThat(DatasetLabelService.parse("")).isEqualTo(DatasetLabels.NONE);
        assertThat(DatasetLabelService.parse("{}").labelsFor("dementia:0.1", "12")).isEmpty();
    }

    @Test
    void anOutageFailsFastDuringTheRetryCooldownInsteadOfRetryingPerCaller() {
        int[] fetches = {0};
        DatasetLabelService service = new DatasetLabelService("http://unused", Duration.ofHours(1)) {
            @Override
            String fetchBody() throws java.io.IOException {
                fetches[0]++;
                throw new java.io.IOException("down");
            }
        };
        hbp.mip.utils.Logger logger = new hbp.mip.utils.Logger("user", "test");

        assertThatThrownBy(() -> service.get(logger)).isInstanceOf(hbp.mip.utils.Exceptions.InternalServerError.class);
        assertThatThrownBy(() -> service.get(logger)).isInstanceOf(hbp.mip.utils.Exceptions.InternalServerError.class);
        // The cooldown shares the failed refresh: the second caller fails without fetching again.
        assertThat(fetches[0]).isEqualTo(1);
    }

    @Test
    void aBlankOrJsonNullAnswerIsRefusedInsteadOfCachedAsAnEmptyCatalog() {
        hbp.mip.utils.Logger logger = new hbp.mip.utils.Logger("user", "test");
        for (String blank : List.of("", "  ", "null")) {
            DatasetLabelService service = new DatasetLabelService("http://unused", Duration.ofHours(1)) {
                @Override
                String fetchBody() {
                    return blank;
                }
            };
            assertThatThrownBy(() -> service.get(logger))
                    .isInstanceOf(hbp.mip.utils.Exceptions.InternalServerError.class);
        }
    }

    @Test
    void anEmptyJsonObjectRemainsAValidEmptyCatalog() {
        DatasetLabelService service = new DatasetLabelService("http://unused", Duration.ofHours(1)) {
            @Override
            String fetchBody() {
                return "{}";
            }
        };
        assertThat(service.get(new hbp.mip.utils.Logger("user", "test"))).isEqualTo(DatasetLabels.NONE);
    }

    @Test
    void keepsTheLabelsForTheTtlAndFailsClosedWhenTheyCannotBeRead() {
        int[] fetches = {0};
        boolean[] failing = {false};
        DatasetLabelService service = new DatasetLabelService("http://unused", Duration.ofHours(1)) {
            @Override
            String fetchBody() throws java.io.IOException {
                fetches[0]++;
                if (failing[0]) {
                    throw new java.io.IOException("down");
                }
                return "{\"m:1\":{\"dataset\":{\"enumerations\":{\"1\":\"A\"}}}}";
            }
        };
        hbp.mip.utils.Logger logger = new hbp.mip.utils.Logger("user", "test");

        assertThat(service.get(logger).labelsFor("m:1", "1")).containsExactly("A");
        failing[0] = true;
        assertThat(service.get(logger).labelsFor("m:1", "1")).containsExactly("A");
        assertThat(fetches[0]).isEqualTo(1);

        DatasetLabelService expired = new DatasetLabelService("http://unused", Duration.ZERO) {
            @Override
            String fetchBody() throws java.io.IOException {
                throw new java.io.IOException("down");
            }
        };
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> expired.get(logger))
                .isInstanceOf(hbp.mip.utils.Exceptions.InternalServerError.class);
    }

    @Test
    void aValidAnswerIsFetchedOverHttpAndCached() throws Exception {
        int[] requests = {0};
        HttpServer server = startServer(exchange -> {
            requests[0]++;
            byte[] body = "{\"m:1\":{\"dataset\":{\"enumerations\":{\"1\":\"A\"}}}}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        try {
            DatasetLabelService service = new DatasetLabelService(url(server), Duration.ofHours(1));
            hbp.mip.utils.Logger logger = new hbp.mip.utils.Logger("user", "test");

            assertThat(service.get(logger).labelsFor("m:1", "1")).containsExactly("A");
            assertThat(service.get(logger).labelsFor("m:1", "1")).containsExactly("A");
            // The TTL serves the second caller from the cache: one fetch, not one per request.
            assertThat(requests[0]).isEqualTo(1);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void anErrorAnswerIsRefusedInsteadOfCached() throws Exception {
        HttpServer server = startServer(exchange -> {
            exchange.sendResponseHeaders(500, -1);
            exchange.close();
        });
        try {
            DatasetLabelService service = new DatasetLabelService(url(server), Duration.ofHours(1));

            assertThatThrownBy(() -> service.get(new hbp.mip.utils.Logger("user", "test")))
                    .isInstanceOf(hbp.mip.utils.Exceptions.InternalServerError.class);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void redirectsAreNotFollowed() throws Exception {
        int[] realRequests = {0};
        HttpServer server = startServer(exchange -> {
            if (exchange.getRequestURI().getPath().equals("/real")) {
                realRequests[0]++;
                byte[] body = "{}".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(body);
                }
                return;
            }
            exchange.getResponseHeaders().add("Location", "/real");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        try {
            DatasetLabelService service = new DatasetLabelService(url(server), Duration.ofHours(1));

            // 302 is not metadata: the answer fails without following, so a chain cannot multiply
            // the connect/read waits under the refresh lock.
            assertThatThrownBy(() -> service.get(new hbp.mip.utils.Logger("user", "test")))
                    .isInstanceOf(hbp.mip.utils.Exceptions.InternalServerError.class);
            assertThat(realRequests[0]).isZero();
        } finally {
            server.stop(0);
        }
    }

    @Test
    void anOversizedAnswerIsRefused() throws Exception {
        // Valid JSON above the cap: without the cap it would parse into an empty catalog, so the
        // fetch-level size error is asserted directly.
        HttpServer server = startServer(exchange -> {
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write("{\"padding\":\"".getBytes(StandardCharsets.UTF_8));
                byte[] chunk = new byte[8192];
                java.util.Arrays.fill(chunk, (byte) 'x');
                for (int written = 0; written < 5_000_100; written += chunk.length) {
                    out.write(chunk);
                }
                out.write("\"}".getBytes(StandardCharsets.UTF_8));
            }
        });
        try {
            DatasetLabelService service = new DatasetLabelService(url(server), Duration.ofHours(1));

            assertThatThrownBy(service::fetchBody)
                    .isInstanceOf(java.io.IOException.class)
                    .hasMessageContaining("size cap");
        } finally {
            server.stop(0);
        }
    }

    private static HttpServer startServer(com.sun.net.httpserver.HttpHandler handler) throws java.io.IOException {
        HttpServer server = HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", handler);
        server.start();
        return server;
    }

    private static String url(HttpServer server) {
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/cdes_metadata";
    }
}
