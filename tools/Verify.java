import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.stream.Stream;

/**
 * Checks the running lab: every log line was loaded and parsed, and each rule raised one alert
 * for the right host. Results are saved in results/. Exits with 1 if anything is wrong.
 *
 * Usage: java tools/Verify.java
 */
public class Verify {

    private static final String ES = "http://localhost:9200";
    private static final String KIBANA = "http://localhost:5601";

    /** Rule ID -> the host that the attack was planted on. */
    private static final Map<String, String> EXPECTED = new TreeMap<>(Map.of(
            "lab-port-scan", "10.20.0.66",
            "lab-new-device", "10.20.0.66",
            "lab-dns-tunneling", "10.20.0.31",
            "lab-beaconing", "10.20.0.23",
            "lab-exfiltration", "10.20.0.18"));

    private static final HttpClient http = HttpClient.newHttpClient();
    private static String auth;

    public static void main(String[] args) throws Exception {
        Properties env = new Properties();
        try (var in = Files.newBufferedReader(Path.of(".env"))) {
            env.load(in);
        }
        String login = "elastic:" + env.getProperty("ELASTIC_PASSWORD");
        auth = "Basic " + Base64.getEncoder().encodeToString(login.getBytes());
        Files.createDirectories(Path.of("results"));

        boolean ok = checkIngest("conn") & checkIngest("dns") & checkParsing();
        if (ok) ok = checkAlerts();
        runQueries();

        System.out.println(ok ? "\nPASS" : "\nFAIL");
        System.exit(ok ? 0 : 1);
    }

    private static boolean checkIngest(String log) throws Exception {
        long expected = 0;
        for (String day : new String[]{"baseline", "attack"}) {
            try (Stream<String> lines = Files.lines(Path.of("replay-logs", day, log + ".log"))) {
                expected += lines.filter(l -> !l.isBlank() && !l.startsWith("#")).count();
            }
        }
        long loaded = 0;
        for (int i = 0; i < 60 && loaded < expected; i++) {
            if (i > 0) Thread.sleep(5000);
            try {
                loaded = Long.parseLong(esql("FROM logs-zeek." + log + "-lab | STATS n = COUNT(*)").get(1));
            } catch (IOException notReady) {
                // The data stream doesn't exist until the first events arrive
            }
        }
        System.out.printf("%s.log: %d of %d events loaded%n", log, loaded, expected);
        return loaded == expected;
    }

    private static boolean checkParsing() throws Exception {
        String reply = send("GET", ES + "/logs-zeek.*/_count?q=_exists_:error.message&filter_path=count", null);
        System.out.println("Lines that failed to parse: " + reply);
        return reply.equals("{\"count\":0}");
    }

    private static boolean checkAlerts() throws Exception {
        for (String rule : EXPECTED.keySet()) {
            send("PATCH", KIBANA + "/api/detection_engine/rules", "{\"rule_id\":\"" + rule + "\",\"enabled\":true}");
        }
        List<String> alerts = List.of();
        for (int i = 0; i < 36 && alerts.size() < EXPECTED.size() + 1; i++) {
            Thread.sleep(5000);
            try {
                alerts = esql("FROM .alerts-security.alerts-default"
                        + " | KEEP kibana.alert.rule.rule_id, source.ip, kibana.alert.severity, kibana.alert.rule.name, @timestamp"
                        + " | SORT kibana.alert.rule.rule_id");
            } catch (IOException notReady) {
                // The alerts index doesn't exist until the first alert
            }
        }
        // Wait a little longer so extra alerts would show up too
        Thread.sleep(15000);
        alerts = esql("FROM .alerts-security.alerts-default"
                + " | KEEP kibana.alert.rule.rule_id, source.ip, kibana.alert.severity, kibana.alert.rule.name, @timestamp"
                + " | SORT kibana.alert.rule.rule_id");
        Files.write(Path.of("results", "alerts.csv"), alerts);
        System.out.println("\nAlerts:");
        alerts.forEach(System.out::println);

        boolean ok = alerts.size() - 1 == EXPECTED.size();
        for (var e : EXPECTED.entrySet()) {
            long hits = alerts.stream().filter(a -> a.startsWith(e.getKey() + "," + e.getValue() + ",")).count();
            if (hits != 1) {
                System.out.printf("%s: expected 1 alert for %s, got %d%n", e.getKey(), e.getValue(), hits);
                ok = false;
            }
        }
        if (!ok) System.out.println(send("GET", KIBANA + "/api/detection_engine/rules/_find?per_page=50", null));
        return ok;
    }

    private static void runQueries() throws Exception {
        List<Path> files;
        try (Stream<Path> list = Files.list(Path.of("queries"))) {
            files = list.sorted().toList();
        }
        for (Path file : files) {
            List<String> rows = esql(Files.readString(file));
            String name = file.getFileName().toString().replace(".esql", "");
            Files.write(Path.of("results", name + ".csv"), rows);
            System.out.println("\n" + name + ":");
            rows.forEach(System.out::println);
        }
    }

    private static List<String> esql(String query) throws Exception {
        String json = query.replace("\\", "\\\\").replace("\"", "\\\"").replace("\r", "").replace("\n", "\\n");
        String reply = send("POST", ES + "/_query?format=csv", "{\"query\":\"" + json + "\"}");
        return new ArrayList<>(reply.lines().toList());
    }

    private static String send(String method, String url, String body) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                .header("Authorization", auth)
                .header("Content-Type", "application/json")
                .header("kbn-xsrf", "true")
                .method(method, body == null
                        ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) {
            throw new IOException(method + " " + url + ": HTTP " + response.statusCode() + " " + response.body());
        }
        return response.body();
    }
}
