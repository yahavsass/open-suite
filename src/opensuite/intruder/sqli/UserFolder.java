package opensuite.intruder.sqli;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** The folder where a user keeps their own SQL injection lists, and the README that says how to write one. */
public final class UserFolder {
    private UserFolder() { }

    /** {@code .opensuite/sql-injection} in the user's home. */
    public static Path path() { return Path.of(System.getProperty("user.home"), ".opensuite", "sql-injection"); }

    private static final String README = String.join("\n",
            "Your own SQL injection lists",
            "",
            "Put a text file here for each database you want to add or change. Open Suite reads the folder each time",
            "the \"Add from list\" chooser opens in Intruder, so there is nothing to restart.",
            "",
            "- A file named like a built-in one (mysql.txt, oracle.txt, postgresql.txt, sqlserver.txt, sqlite.txt,",
            "  generic.txt) replaces it. A file with another name adds a database.",
            "- A file that cannot be read is listed in the chooser with the line and the reason. The others still load.",
            "",
            "The format is lines separated by tabs. A line starting with # is a comment.",
            "",
            "  title<TAB>the name shown in the list",
            "  error<TAB>label<TAB>a regular expression that finds this database's error in an answer",
            "  probe<TAB>technique<TAB>context<TAB>pair<TAB>role<TAB>delay<TAB>priority<TAB>note<TAB>payload",
            "",
            "technique  ERROR, BOOLEAN or TIME",
            "context    number, single (a single-quoted string) or double",
            "pair       a name shared by the TRUE and the FALSE variant of one BOOLEAN test; empty otherwise",
            "role       TRUE or FALSE for a BOOLEAN probe; empty otherwise",
            "delay      seconds, 1 to 5, for a TIME probe; empty otherwise",
            "priority   1 (the most likely to show something) to 9; a list runs from 1 up, and the limit in the",
            "           chooser keeps the first ones",
            "payload    the rest of the line, exactly as it is sent; it may hold bars and spaces",
            "",
            "These are detection payloads: they should show that a value reaches a query, not read or change data.",
            "The built-in files are in the project under src/opensuite/intruder/sqli and are good examples.",
            "");

    /** Make the folder, and put the README in it unless one is there already. */
    public static void prepare(Path dir) throws IOException {
        Files.createDirectories(dir);
        Path readme = dir.resolve("README.txt");
        if (!Files.exists(readme)) Files.writeString(readme, README, StandardCharsets.US_ASCII);
    }
}
