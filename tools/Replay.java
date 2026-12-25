import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Copies Zeek logs into replay-logs/ with every timestamp moved forward so the last event is now.
 * Detection rules only look at recent events, so the November sample logs would never match.
 *
 * Usage: java tools/Replay.java ../NetAnomalyLab/sample-logs
 */
public class Replay {

    public static void main(String[] args) throws IOException {
        if (args.length != 1) {
            System.err.println("Usage: java tools/Replay.java <folder with baseline/ and attack/>");
            System.exit(1);
        }
        Path in = Path.of(args[0]);
        Path out = Path.of("replay-logs");

        List<Path> logs = new ArrayList<>();
        for (String day : new String[]{"baseline", "attack"}) {
            for (String name : new String[]{"conn.log", "dns.log"}) logs.add(Path.of(day, name));
        }

        double newest = 0;
        for (Path log : logs) {
            for (String line : Files.readAllLines(in.resolve(log))) {
                if (isEvent(line)) newest = Math.max(newest, time(line));
            }
        }
        double shift = System.currentTimeMillis() / 1000.0 - newest;

        for (Path log : logs) {
            List<String> moved = new ArrayList<>();
            int events = 0;
            for (String line : Files.readAllLines(in.resolve(log))) {
                if (isEvent(line)) {
                    line = String.format(Locale.ROOT, "%.6f", time(line) + shift) + line.substring(line.indexOf('\t'));
                    events++;
                }
                moved.add(line);
            }
            Path target = out.resolve(log);
            Files.createDirectories(target.getParent());
            Files.write(target, moved);
            System.out.println(target + ": " + events + " events");
        }
    }

    private static boolean isEvent(String line) {
        return !line.isBlank() && !line.startsWith("#");
    }

    private static double time(String line) {
        return Double.parseDouble(line.substring(0, line.indexOf('\t')));
    }
}
