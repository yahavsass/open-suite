package opensuite.gate;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Interesting input handling: the application treats a character as more than text. That cannot be seen in one response;
 * it shows as <em>two</em>: the character is answered one way, and the same character written as an escape (a backslash
 * before it) another, and does so every time, while a page that does not read the character answers both alike.
 *
 * <p>So each character is sent, with a random word after it, twice, and its escape twice, with other words. A character is
 * interesting when its answers agree with each other, its escape's answers agree with each other, and the two differ;
 * the page must also be steady, and plain text and its escape must be answered alike (or any backslash is the cause, and
 * says nothing about the character). It says what to look at next, not what is wrong: the character may close a string,
 * start a template or be written back into a script, and each takes a probe of its own. Responses are compared by their
 * {@link Pollution#shape shape}. No class of the engine is used here, so the judgement can be tried without one.
 */
public final class InterestingInput {

    private InterestingInput() {}

    private static final List<String> MEDIUM = List.of("'", "\"", "$", "{", "<");
    private static final List<String> HIGH = List.of("'", "\"", "$", "{", "<", "`", ";", "|", "%", "(");

    /** The characters to try at an attack strength: 0 for the lowest (none), 1 for medium, 2 and above for the most. */
    public static List<String> characters(int level) {
        return level <= 0 ? List.of() : level == 1 ? MEDIUM : HIGH;
    }

    /** The two values of a probe, to follow the original value: the character and a word, and the same with a backslash first. */
    public record Pair(String plain, String escaped) {}

    public static Pair pair(String character, String word) {
        return new Pair(character + word, "\\" + character + word);
    }

    /** How a page may write a character back: as markup, as a string of its own format, or encoded. */
    private static final Map<String, List<String>> WRITTEN = Map.ofEntries(
            Map.entry("'", List.of("&#39;", "&#039;", "&#x27;", "&apos;", "%27", "\\u0027", "\\x27")),
            Map.entry("\"", List.of("&quot;", "&#34;", "&#034;", "&#x22;", "%22", "\\\"", "\\u0022", "\\x22")),
            Map.entry("<", List.of("&lt;", "&#60;", "&#060;", "&#x3c;", "%3C", "%3c", "\\u003c", "\\u003C", "\\x3c")),
            Map.entry("$", List.of("&#36;", "&#x24;", "%24", "\\u0024")),
            Map.entry("{", List.of("&#123;", "&#x7b;", "%7B", "%7b", "\\u007b", "\\u007B")),
            Map.entry("`", List.of("&#96;", "&#x60;", "%60", "\\u0060")),
            Map.entry(";", List.of("&#59;", "&#x3b;", "%3B", "%3b", "\\u003b")),
            Map.entry("|", List.of("&#124;", "&#x7c;", "%7C", "%7c", "\\u007c")),
            Map.entry("%", List.of("&#37;", "&#x25;", "%25", "\\u0025")),
            Map.entry("(", List.of("&#40;", "&#x28;", "%28", "\\u0028")));

    /**
     * Everything a page may give back of a probe's character and word, longest first, for taking out of the response before
     * its shape is read: with and without the backslash, and with the character written the ways a page writes it (an entity,
     * a string escape, a percent code). What is left is the page, so that a reflection that is a character longer is not a change.
     */
    public static List<String> echoes(String character, String word) {
        Set<String> forms = new LinkedHashSet<>();
        List<String> writings = new ArrayList<>();
        writings.add(character);
        writings.addAll(WRITTEN.getOrDefault(character, List.of()));
        for (String w : writings) {
            for (String slash : new String[] { "", "\\", "\\\\", "%5C", "%5c" }) forms.add(slash + w + word);
        }
        forms.add(word);
        List<String> out = new ArrayList<>(forms);
        out.sort((a, b) -> b.length() - a.length());
        return out;
    }

    /** What was found: the character and how its answer differed from its escape's. */
    public record Finding(String character, String detail) {}

    /** Statuses of a firewall or a server that will not take the request, not of an application that read the character. */
    private static boolean refusal(Pollution.Shape s) {
        return switch (s.status()) { case 403, 405, 406, 413, 414, 429, 431, 501 -> true; default -> false; };
    }

    /** Whether a backslash changes the answer even before a letter: then the backslash is the cause, for every character. */
    public static boolean backslashMatters(Pollution.Shape plain, Pollution.Shape escaped) {
        return plain == null || escaped == null || !plain.sameAs(escaped);
    }

    /**
     * The character as a finding, or null.
     *
     * @param base    the request as it was
     * @param base2   the request as it was, once more
     * @param plain1  the character and a word
     * @param escaped1 the character with a backslash before it, and a word
     * @param plain2  the character and another word
     * @param escaped2 the escaped character and that word
     */
    public static Finding judge(String character, Pollution.Shape base, Pollution.Shape base2, Pollution.Shape plain1,
                                Pollution.Shape escaped1, Pollution.Shape plain2, Pollution.Shape escaped2) {
        if (base == null || base2 == null || plain1 == null || escaped1 == null || plain2 == null || escaped2 == null) return null;
        if (!base.sameAs(base2)) return null;
        if (!plain1.sameAs(plain2) || !escaped1.sameAs(escaped2)) return null;
        // Two answers that differ by size alone are alike: a page that writes the character back, and its backslash, is longer by them.
        if (plain1.sameKindAs(escaped1)) return null;
        if (refusal(plain1) || refusal(escaped1)) return null;
        return new Finding(character, "with " + character + " the response was " + plain1 + ", with \\" + character + " it was " + escaped1
                + " (" + Pollution.describe(escaped1, plain1) + ")");
    }
}
