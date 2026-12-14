import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * LogiSupply Case 5 - Flaw 6 (Unauthenticated IoT telemetry), VULNERABLE version.
 *
 * POST /iot/v1/telemetry accepts any payload from any caller. No API key, no
 * token, no signature, no device identity is checked.
 */
public class TelemetryServer {

    private static final Map<String, Integer> STOCK_LEVELS = new ConcurrentHashMap<>();
    private static final Pattern SKU_FIELD = Pattern.compile("\"sku\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern STOCK_FIELD = Pattern.compile("\"stock\"\\s*:\\s*(-?\\d{1,6})");

    public static void main(String[] args) throws Exception {
        STOCK_LEVELS.put("SKU-001", 120);
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 18080;
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/health", ex -> respond(ex, 200, "ok"));
        server.createContext("/inventory/SKU-001",
                ex -> respond(ex, 200, "stock=" + STOCK_LEVELS.get("SKU-001")));
        server.createContext("/iot/v1/telemetry", TelemetryServer::handleTelemetry);
        server.setExecutor(null);
        server.start();
        System.out.println("listening=" + port + " auth=none");
    }

    private static void handleTelemetry(HttpExchange exchange) throws IOException {
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            respond(exchange, 405, "method not allowed");
            return;
        }
        String body = new String(exchange.getRequestBody().readAllBytes(),
                StandardCharsets.UTF_8);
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
        // VULNERABLE: no authentication, no device identity, no range validation.
        STOCK_LEVELS.put(sku, stock);
        String message = "accepted sku=" + sku + " stock=" + stock
                + (stock == 0 ? " reorder=triggered" : "");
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
