import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * LogiSupply Case 5 - Flaw 6 (Unauthenticated IoT telemetry), SECURE version.
 *
 * 1. Every telemetry request must carry the X-API-Key header, compared in
 *    constant time with a secret read from the environment (never hardcoded).
 * 2. Payload size, SKU, and stock range are validated before a state change.
 *    Fields are extracted with regular expressions; this minimal demo is not
 *    a full JSON parser.
 * 3. The shared API key authenticates the request holder but does not identify
 *    a specific device. TLS/mTLS, per-device keys, replay protection and audit
 *    logging are production recommendations, not implemented in this demo.
 */
public class TelemetryServer {

    private static final int MAX_BODY_BYTES = 512;
    private static final int MIN_STOCK = 0;
    private static final int MAX_STOCK = 1000;
    private static final Map<String, Integer> STOCK_LEVELS = new ConcurrentHashMap<>();
    private static final Pattern SKU_FIELD = Pattern.compile("\"sku\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern STOCK_FIELD = Pattern.compile("\"stock\"\\s*:\\s*(-?\\d{1,6})");
    private static final String EXPECTED_KEY = System.getenv("LOGI_API_KEY");

    public static void main(String[] args) throws Exception {
        if (EXPECTED_KEY == null || EXPECTED_KEY.length() < 16) {
            System.err.println("LOGI_API_KEY must be set to at least 16 characters");
            System.exit(2);
        }
        STOCK_LEVELS.put("SKU-001", 120);
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 18080;
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/health", ex -> respond(ex, 200, "ok"));
        server.createContext("/inventory/SKU-001",
                ex -> respond(ex, 200, "stock=" + STOCK_LEVELS.get("SKU-001")));
        server.createContext("/iot/v1/telemetry", TelemetryServer::handleTelemetry);
        server.setExecutor(null);
        server.start();
        System.out.println("listening=" + port + " auth=api-key");
    }

    private static boolean authorized(HttpExchange exchange) {
        String supplied = exchange.getRequestHeaders().getFirst("X-API-Key");
        if (supplied == null) {
            return false;
        }
        return MessageDigest.isEqual(supplied.getBytes(StandardCharsets.UTF_8),
                EXPECTED_KEY.getBytes(StandardCharsets.UTF_8));
    }

    private static void handleTelemetry(HttpExchange exchange) throws IOException {
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            respond(exchange, 405, "method not allowed");
            return;
        }
        if (!authorized(exchange)) {
            System.out.println("telemetry rejected reason=missing_or_invalid_api_key");
            respond(exchange, 401, "unauthorized");
            return;
        }
        byte[] raw = exchange.getRequestBody().readNBytes(MAX_BODY_BYTES + 1);
        if (raw.length > MAX_BODY_BYTES) {
            respond(exchange, 413, "payload too large");
            return;
        }
        String body = new String(raw, StandardCharsets.UTF_8);
        Matcher skuMatcher = SKU_FIELD.matcher(body);
        Matcher stockMatcher = STOCK_FIELD.matcher(body);
        if (!skuMatcher.find() || !stockMatcher.find()) {
            respond(exchange, 400, "bad payload");
            return;
        }
        String sku = skuMatcher.group(1);
        int stock;
        try {
            stock = Integer.parseInt(stockMatcher.group(1));
        } catch (NumberFormatException e) {
            respond(exchange, 400, "bad stock value");
            return;
        }
        if (!STOCK_LEVELS.containsKey(sku) || stock < MIN_STOCK || stock > MAX_STOCK) {
            respond(exchange, 422, "invalid telemetry");
            return;
        }
        STOCK_LEVELS.put(sku, stock);
        String message = "accepted sku=" + sku + " stock=" + stock;
        System.out.println("telemetry " + message);
        respond(exchange, 200, message);
    }

    private static void respond(HttpExchange exchange, int status, String body)
            throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
