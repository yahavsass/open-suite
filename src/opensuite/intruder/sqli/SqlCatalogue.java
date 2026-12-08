package opensuite.intruder.sqli;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * The bundled databases, read once from the files beside this class, and the payload lists made from them.
 * Nothing in it changes after it is built.
 */
public final class SqlCatalogue {

    /**
     * One entry of the "Add from list" chooser: its title (with how many payloads) and its probes,
     * the most likely first, each payload once.
     */
    public record NamedList(String name, List<Probe> probes) {
        public NamedList { probes = List.copyOf(probes); }

        /** Every payload, the most likely first. */
        public List<String> items() { return items(Integer.MAX_VALUE); }

        /**
         * The first {@code limit} payloads, the most likely first. A true and a false variant are never parted:
         * when the limit falls between them, the partner comes too, so the result may be one over.
         */
        public List<String> items(int limit) {
            if (limit < 1) throw new IllegalArgumentException("the limit must be at least 1");
            int take = Math.min(limit, probes.size());
            Set<String> pairs = new HashSet<>();
            for (Probe p : probes.subList(0, take)) if (p.role() != null) pairs.add(p.pair());
            List<String> out = new ArrayList<>();
            for (int i = 0; i < probes.size(); i++) {
                Probe p = probes.get(i);
                if (i < take || (p.role() != null && pairs.contains(p.pair()))) out.add(p.text());
            }
            return out;
        }
    }

    private static final String GENERIC = "generic";

    /** A user's file that could not be used, and why. */
    public record Problem(String file, String reason) { }

    /** The largest file of the user's that is read. */
    public static final int MAX_FILE_BYTES = 1 << 20;

    private final List<Dbms> databases;
    private final List<Problem> problems;

    private SqlCatalogue(List<Dbms> databases, List<Problem> problems) {
        this.databases = List.copyOf(databases);
        this.problems = List.copyOf(problems);
    }

    private static final class Holder {
        static final SqlCatalogue STANDARD = load();
    }

    /** The bundled catalogue. */
    public static SqlCatalogue standard() { return Holder.STANDARD; }

    /**
     * The bundled catalogue with the user's files from {@code userDir} on top: a file named like a bundled
     * database replaces it, any other adds one. A file that cannot be used is a {@link Problem}, and the rest still load.
     */
    public static SqlCatalogue load(Path userDir) {
        if (userDir == null || !Files.isDirectory(userDir)) return standard();
        Map<String, Dbms> byId = new LinkedHashMap<>();
        for (Dbms d : standard().databases()) byId.put(d.id(), d);
        List<Problem> problems = new ArrayList<>();
        List<Path> files;
        try (Stream<Path> list = Files.list(userDir)) {
            files = list.filter(f -> Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS))
                    .filter(f -> f.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".txt"))
                    .filter(f -> !IGNORED.contains(f.getFileName().toString().toLowerCase(Locale.ROOT)))
                    .sorted().toList();
        } catch (IOException e) {
            return new SqlCatalogue(standard().databases(), List.of(new Problem(userDir.toString(), "the folder cannot be read: " + e.getMessage())));
        }
        for (Path f : files) {
            String name = f.getFileName().toString();
            try {
                if (Files.size(f) > MAX_FILE_BYTES) throw new IllegalArgumentException("the file is larger than " + (MAX_FILE_BYTES >> 20) + " MB");
                String id = name.substring(0, name.length() - ".txt".length());
                byId.put(id, ProbeFile.parse(id, Files.readAllLines(f, StandardCharsets.UTF_8)));
            } catch (IllegalArgumentException e) {
                problems.add(new Problem(name, e.getMessage()));
            } catch (IOException e) {
                problems.add(new Problem(name, "the file cannot be read as text"));
            }
        }
        return new SqlCatalogue(new ArrayList<>(byId.values()), problems);
    }

    /** Files in the user's folder that are not lists. */
    private static final Set<String> IGNORED = Set.of("readme.txt", "index.txt");

    /** The user's files that could not be used; empty for the bundled catalogue. */
    public List<Problem> problems() { return problems; }

    private static SqlCatalogue load() {
        List<Dbms> all = new ArrayList<>();
        for (String raw : lines("index.txt")) {
            String id = raw.strip();
            if (!id.isEmpty()) all.add(ProbeFile.parse(id, lines(id + ".txt")));
        }
        return new SqlCatalogue(all, List.of());
    }

    private static List<String> lines(String resource) {
        try (InputStream in = SqlCatalogue.class.getResourceAsStream(resource)) {
            if (in == null) throw new IllegalStateException("the SQL injection file " + resource + " is missing");
            BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            return r.lines().toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** The generic file and each database's own. */
    public List<Dbms> databases() { return databases; }

    /**
     * The lists the chooser offers: any database (the generic probes), each database alphabetically (the generic
     * probes and its own), and all databases. Each runs from the most likely probe to the least, and holds
     * a payload once.
     */
    public List<NamedList> lists() {
        Dbms generic = databases.stream().filter(d -> d.id().equals(GENERIC)).findFirst().orElseThrow();
        List<Dbms> others = databases.stream().filter(d -> d != generic)
                .sorted(Comparator.comparing(d -> d.title().toLowerCase(Locale.ROOT))).toList();
        List<NamedList> out = new ArrayList<>();
        out.add(named("any database", generic.probes()));
        List<Probe> everything = new ArrayList<>(generic.probes());
        for (Dbms d : others) {
            List<Probe> probes = new ArrayList<>(generic.probes());
            probes.addAll(d.probes());
            out.add(named(d.title(), probes));
            everything.addAll(d.probes());
        }
        out.add(named("all databases", everything));
        return List.copyOf(out);
    }

    private static NamedList named(String what, List<Probe> probes) {
        List<Probe> sorted = new ArrayList<>(probes);
        sorted.sort(Comparator.comparingInt(Probe::priority));   // stable: equal priorities keep their order
        List<Probe> once = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        int waits = 0, delay = 0;
        for (Probe p : sorted) {
            if (!seen.add(p.text())) continue;
            once.add(p);
            if (p.technique() == Technique.TIME) { waits++; delay = Math.max(delay, p.delaySeconds()); }
        }
        String detail = once.size() + " payloads" + (waits > 0 ? ", " + waits + " wait " + delay + " s" : "");
        return new NamedList("SQL injection for " + what + " (" + detail + ")", once);
    }

    /** Every probe, in any database, whose payload is exactly this text; none when it is not one of ours. */
    public List<Probe> probesFor(String payload) {
        List<Probe> out = new ArrayList<>();
        for (Dbms d : databases)
            for (Probe p : d.probes())
                if (p.text().equals(payload)) out.add(p);
        return out;
    }
}
