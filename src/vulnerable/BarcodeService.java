import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/**
 * LogiSupply Case 5 - Flaw 4 (Command injection in barcodes), VULNERABLE version.
 *
 * User-controlled barcode text is concatenated into a cmd.exe command line.
 */
public class BarcodeService {

    static String generate(String input) throws Exception {
        ProcessBuilder builder = new ProcessBuilder(
                "cmd.exe", "/c", "echo LOGISUPPLY-BARCODE " + input);
        builder.redirectErrorStream(true);
        Process process = builder.start();
        String output = new String(process.getInputStream().readAllBytes(),
                StandardCharsets.UTF_8);
        boolean finished = process.waitFor(5, TimeUnit.SECONDS);
        if (!finished) {
            process.destroyForcibly();
        }
        String exit = finished ? "exit=" + process.exitValue() : "timeout";
        return exit + " output=" + output.replace("\r", "").replace("\n", " ").trim();
    }

    public static void main(String[] args) {
        if (args.length == 0) {
            System.out.println("usage: BarcodeService <barcode-text>");
            return;
        }
        try {
            System.out.println("result=" + generate(args[0]));
        } catch (Exception e) {
            System.out.println("result=ERROR " + e.getMessage());
        }
    }
}
