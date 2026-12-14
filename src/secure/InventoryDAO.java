import java.util.ArrayDeque;
import java.util.Deque;

/**
 * LogiSupply Case 5 - Flaw 3 (Resource leaks in streams), SECURE version.
 *
 * Every borrowed connection is wrapped in an AutoCloseable lease and used in
 * try-with-resources, so it is released on normal return and on every exception.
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

        Lease borrow() {
            String connection = idle.pollFirst();
            if (connection == null) {
                throw new IllegalStateException("Connection pool exhausted");
            }
            return new Lease(connection);
        }

        void release(String connection) {
            if (connection != null) {
                idle.addLast(connection);
            }
        }

        int idleCount() {
            return idle.size();
        }

        class Lease implements AutoCloseable {
            private final String connection;

            Lease(String connection) {
                this.connection = connection;
            }

            String name() {
                return connection;
            }

            @Override
            public void close() {
                release(connection);
            }
        }
    }

    static class InventoryService {
        private final ConnectionPool pool;

        InventoryService(ConnectionPool pool) {
            this.pool = pool;
        }

        String lookup(String sku) {
            try (ConnectionPool.Lease lease = pool.borrow()) {
                if (!sku.matches("[A-Z]{3}-[0-9]{3}")) {
                    return "handled error on " + lease.name() + " (connection released)";
                }
                return "stock(SKU-001)=321 via " + lease.name();
            }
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
