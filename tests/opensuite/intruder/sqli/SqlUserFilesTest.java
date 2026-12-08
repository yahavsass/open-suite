package opensuite.intruder.sqli;

import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** A user's own files beside the bundled ones: a same-named file replaces, a new name adds, a bad one is reported. */
public final class SqlUserFilesTest {

    private static String line(String... f) { return String.join("\t", f); }

    private static String file(String title, String payload) {
        return line("title", title) + "\n"
                + line("error", "Own error", "own failure") + "\n"
                + line("probe", "ERROR", "single", "", "", "", "1", "my own probe", payload) + "\n";
    }

    private static Path dir() {
        try {
            Path d = Files.createTempDirectory("opensuite-sqli");
            d.toFile().deleteOnExit();
            return d;
        } catch (IOException e) { throw new RuntimeException(e); }
    }

    private static void write(Path dir, String name, String content) {
        try { Files.writeString(dir.resolve(name), content, StandardCharsets.UTF_8); }
        catch (IOException e) { throw new RuntimeException(e); }
    }

    private static void prepare(Path d) {
        try { UserFolder.prepare(d); } catch (IOException e) { throw new RuntimeException(e); }
    }

    private static Dbms db(SqlCatalogue c, String id) {
        return c.databases().stream().filter(d -> d.id().equals(id)).findFirst().orElse(null);
    }

    public void run() {
        Harness.suite("sql injection user files");

        Harness.test("a missing or empty folder leaves the bundled databases as they are", () -> {
            Expect.equal(SqlCatalogue.load(Path.of("/no/such/folder/for/opensuite")).databases().size(), 6, "missing folder");
            Expect.equal(SqlCatalogue.load(dir()).databases().size(), 6, "empty folder");
            Expect.isTrue(SqlCatalogue.load(dir()).problems().isEmpty(), "no problems");
        });

        Harness.test("a file with a new name adds a database, listed with the rest", () -> {
            Path d = dir();
            write(d, "mariadb-extra.txt", file("My extra database", "' AND 'q'='q"));
            SqlCatalogue c = SqlCatalogue.load(d);
            Expect.equal(c.databases().size(), 7, "one more");
            Expect.isTrue(db(c, "mariadb-extra") != null, "it is there");
            Expect.isTrue(c.lists().stream().anyMatch(l -> l.name().contains("My extra database")), "and has its list");
            Expect.equal(c.lists().size(), 8, "any, six databases, all");
            Expect.isTrue(c.lists().get(c.lists().size() - 1).items().contains("' AND 'q'='q"), "and is in the all list");
        });

        Harness.test("a file with a bundled database's name replaces it", () -> {
            Path d = dir();
            write(d, "mysql.txt", file("My own MySQL", "' OR 'z'='z"));
            SqlCatalogue c = SqlCatalogue.load(d);
            Expect.equal(c.databases().size(), 6, "still six");
            Expect.equal(db(c, "mysql").title(), "My own MySQL", "the user's file won");
            Expect.equal(db(c, "mysql").probes().size(), 1, "with its own probes");
            Expect.equal(db(SqlCatalogue.standard(), "mysql").title(), "MySQL and MariaDB", "the bundled catalogue is untouched");
        });

        Harness.test("a bad file is reported with its name and line, and the others still load", () -> {
            Path d = dir();
            write(d, "broken.txt", line("title", "Broken") + "\n" + line("probe", "ERROR", "single", "", "", "", "12", "n", "'") + "\n");
            write(d, "good.txt", file("A good one", "' AND 'g'='g"));
            SqlCatalogue c = SqlCatalogue.load(d);
            Expect.equal(c.problems().size(), 1, "one problem");
            Expect.equal(c.problems().get(0).file(), "broken.txt", "named");
            Expect.isTrue(c.problems().get(0).reason().contains("line 2"), "with its line: " + c.problems().get(0).reason());
            Expect.isTrue(db(c, "good") != null && db(c, "broken") == null, "the good one loads, the broken one does not");
        });

        Harness.test("a file that is not text, or is too large, is a problem and not a crash", () -> {
            Path d = dir();
            try {
                Files.write(d.resolve("binary.txt"), new byte[]{(byte) 0xff, (byte) 0xfe, 0, 1, (byte) 0xc3, 0x28});
                Files.write(d.resolve("huge.txt"), new byte[SqlCatalogue.MAX_FILE_BYTES + 1]);
            } catch (IOException e) { throw new RuntimeException(e); }
            SqlCatalogue c = SqlCatalogue.load(d);
            Expect.equal(c.problems().size(), 2, "both reported");
            Expect.equal(c.databases().size(), 6, "nothing added");
        });

        Harness.test("the README and other files that are not lists are ignored", () -> {
            Path d = dir();
            write(d, "README.txt", "How to write a list");
            write(d, "notes.md", "not a list");
            write(d, "index.txt", "not an index here");
            SqlCatalogue c = SqlCatalogue.load(d);
            Expect.equal(c.databases().size(), 6, "nothing added");
            Expect.isTrue(c.problems().isEmpty(), "and nothing reported");
        });

        Harness.test("preparing the folder makes it with a README that says how, and never overwrites one", () -> {
            Path d = dir().resolve("sql-injection");
            prepare(d);
            Path readme = d.resolve("README.txt");
            Expect.isTrue(Files.isRegularFile(readme), "a README");
            String text;
            try { text = Files.readString(readme); } catch (IOException e) { throw new RuntimeException(e); }
            Expect.isTrue(text.contains("priority") && text.contains("title") && text.contains("replaces"), "it explains the format and the replacing");
            write(d, "README.txt", "mine");
            prepare(d);
            try { Expect.equal(Files.readString(readme), "mine", "left alone"); } catch (IOException e) { throw new RuntimeException(e); }
        });
    }
}
