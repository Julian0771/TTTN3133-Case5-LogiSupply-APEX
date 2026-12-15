import java.util.regex.Pattern;

/**
 * LogiSupply Case 5 - Flaw 4 (Command injection in barcodes), SECURE version.
 *
 * 1. Input is validated against a strict allowlist.
 * 2. No shell is used. The validated text is returned as simulated output;
 *    this demo does not generate a barcode image. If an external renderer is
 *    needed, call it through ProcessBuilder with a fixed executable and
 *    separate argv.
 */
public class BarcodeService {

    private static final Pattern ALLOWED = Pattern.compile("^[A-Za-z0-9-]{1,32}$");

    static String generate(String input) {
        if (input == null || !ALLOWED.matcher(input).matches()) {
            throw new IllegalArgumentException("barcode text must match [A-Za-z0-9-]{1,32}");
        }
        return "LOGI-BARCODE-" + input;
    }

    public static void main(String[] args) {
        if (args.length == 0) {
            System.out.println("usage: BarcodeService <barcode-text>");
            return;
        }
        try {
            System.out.println("result=" + generate(args[0]));
        } catch (IllegalArgumentException e) {
            System.out.println("result=REJECTED " + e.getMessage());
        }
    }
}
