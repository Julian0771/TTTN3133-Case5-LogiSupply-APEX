import java.util.ArrayDeque;
import java.util.Deque;

/**
 * LogiSupply Case 5 - Flaw 3 (Resource leaks in streams), VULNERABLE version.
 *
 * The database connection is borrowed inside lookup(), but the error path
 * returns without releasing it. Repeated errors exhaust the connection pool.
 */
public class InventoryDAO {

    static final int POOL_SIZE = 3;

    static class ConnectionPool {
        private final Deque<String> idle = new ArrayDeque<>();

        ConnectionPool(int size) {
            for (int i = 1; i <= size; i++) {
                idle.addLast("db-conn-" + i);
            }
        }

        String borrow() {
            return idle.pollFirst();
        }

        void release(String connection) {
            if (connection != null) {
                idle.addLast(connection);
            }
        }

        int idleCount() {
            return idle.size();
        }
    }

    static class InventoryService {
        private final ConnectionPool pool;

        InventoryService(ConnectionPool pool) {
            this.pool = pool;
        }

        String lookup(String sku) {
            String connection = pool.borrow();
            if (connection == null) {
                throw new IllegalStateException("Connection pool exhausted");
            }
            if (!sku.matches("[A-Z]{3}-[0-9]{3}")) {
                // BUG: return on the error path. No finally, no try-with-resources.
                return "handled error on " + connection + " (connection not released)";
            }
            return "stock(SKU-001)=321 via " + connection;
        }
    }

    public static void main(String[] args) {
        int failures = args.length > 0 ? Integer.parseInt(args[0]) : 5;
        ConnectionPool pool = new ConnectionPool(POOL_SIZE);
        InventoryService service = new InventoryService(pool);

        for (int i = 1; i <= failures; i++) {
            String result;
            try {
                result = service.lookup("bad sku #" + i);
            } catch (Exception e) {
                result = e.getMessage();
            }
            System.out.println("error-query#" + i + " -> " + result
                    + " | idle=" + pool.idleCount() + "/" + POOL_SIZE);
        }

        try {
            String result = service.lookup("SKU-001");
            System.out.println("valid-query -> " + result
                    + " | idle=" + pool.idleCount() + "/" + POOL_SIZE);
        } catch (Exception e) {
            System.out.println("valid-query -> FAILED: " + e.getMessage()
                    + " | idle=" + pool.idleCount() + "/" + POOL_SIZE);
        }
    }
}
