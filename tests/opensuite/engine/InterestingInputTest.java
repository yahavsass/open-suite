package opensuite.engine;

import opensuite.gate.InterestingInput;
import opensuite.gate.Pollution;
import opensuite.testkit.Expect;
import opensuite.testkit.Harness;

import java.util.List;

/**
 * Interesting input handling: a character that the application treats as more than text shows itself as a response that
 * differs between the character and the character written as an escape, again and again, where plain text does not.
 */
public final class InterestingInputTest {

    private static Pollution.Shape json(int status, String body) { return Pollution.shape(status, "application/json", body); }

    private static final Pollution.Shape OK = json(200, "{\"results\":[],\"count\":0}");
    private static final Pollution.Shape FAILED = json(500, "{\"error\":\"syntax\"}");

    public void run() {
        Harness.suite("interesting input handling");

        Harness.test("how many characters are tried depends on how hard the audit is asked to look", () -> {
            Expect.equal(InterestingInput.characters(0), List.of(), "none at the lowest");
            Expect.equal(InterestingInput.characters(1), List.of("'", "\"", "$", "{", "<"), "the five that start the commonest kinds of injection");
            Expect.isTrue(InterestingInput.characters(2).containsAll(InterestingInput.characters(1)) && InterestingInput.characters(2).size() > 5, "more at the highest");
            Expect.isTrue(InterestingInput.characters(5).equals(InterestingInput.characters(2)), "no more than that");
        });

        Harness.test("a probe is the character and a word, and the same with a backslash before the character", () -> {
            InterestingInput.Pair p = InterestingInput.pair("'", "zqword");
            Expect.equal(p.plain(), "'zqword", "plain");
            Expect.equal(p.escaped(), "\\'zqword", "escaped");
        });

        Harness.test("what a page gives back of a probe is taken out in the ways it writes the character, so a longer echo is not a change", () -> {
            String w = "zqword";
            for (String c : InterestingInput.characters(2)) {
                List<String> forms = InterestingInput.echoes(c, w);
                for (int i = 1; i < forms.size(); i++) Expect.isTrue(forms.get(i - 1).length() >= forms.get(i).length(), "longest first");
                Expect.isTrue(forms.contains(c + w) && forms.contains("\\" + c + w) && forms.contains(w), "as sent, escaped and the word, for " + c);
            }
            // A page that echoes the character as markup, and the escape with its backslash, differs by length only.
            Pollution.Shape a = Pollution.shape(200, "text/html", "<p>You typed: &#39;" + w + "</p>", InterestingInput.echoes("'", w).toArray(new String[0]));
            Pollution.Shape b = Pollution.shape(200, "text/html", "<p>You typed: \\&#39;" + w + "</p>", InterestingInput.echoes("'", w).toArray(new String[0]));
            Pollution.Shape plain = Pollution.shape(200, "text/html", "<p>You typed: </p>");
            Expect.isTrue(a.sameAs(plain) && b.sameAs(plain), "both come to the page without them");
            Pollution.Shape js = Pollution.shape(200, "application/json", "{\"q\":\"\\\"" + w + "\"}", InterestingInput.echoes("\"", w).toArray(new String[0]));
            Expect.isTrue(js.sameAs(Pollution.shape(200, "application/json", "{\"q\":\"\"}")), "a quote written as a JSON string escapes it");
        });

        Harness.test("a page that gives a character back as an entity, however it writes it, is the page without it", () -> {
            String w = "zqword";
            String[][] pages = { { "'", "&#039;" }, { "\"", "&#034;" }, { "<", "&#060;" }, { "$", "&#36;" }, { "{", "&#123;" }, { "`", "&#96;" },
                    { ";", "&#59;" }, { "|", "&#124;" }, { "%", "&#37;" }, { "(", "&#40;" } };
            for (String[] p : pages) {
                String[] erase = InterestingInput.echoes(p[0], w).toArray(new String[0]);
                Pollution.Shape bare = Pollution.shape(200, "text/html", "<p>You typed: </p>");
                Expect.isTrue(bare.sameAs(Pollution.shape(200, "text/html", "<p>You typed: " + p[1] + w + "</p>", erase)), "written as " + p[1]);
                Expect.isTrue(bare.sameAs(Pollution.shape(200, "text/html", "<p>You typed: \\" + p[1] + w + "</p>", erase)), "written as " + p[1] + " after a backslash");
            }
        });

        Harness.test("answers that differ by size alone are alike, and a refusal of any usual kind is not the application reading the character", () -> {
            Pollution.Shape small = Pollution.shape(200, "text/html", "<html><body><p>a</p></body></html>");
            Pollution.Shape large = Pollution.shape(200, "text/html", "<html><body><p>" + "a".repeat(400) + "</p></body></html>");
            Expect.isFalse(small.sameAs(large), "the sizes differ");
            Expect.isTrue(small.sameKindAs(large), "but they are of one kind");
            Expect.isNull(InterestingInput.judge("'", small, small, large, small, large, small), "a longer echo is no finding");
            for (int status : new int[] { 403, 405, 406, 413, 414, 429, 431, 501 }) {
                Pollution.Shape refused = Pollution.shape(status, "text/plain", "no");
                Expect.isNull(InterestingInput.judge("'", OK, OK, refused, OK, refused, OK), "status " + status);
            }
            Expect.notNull(InterestingInput.judge("'", OK, OK, json(400, "{\"error\":\"syntax\"}"), OK, json(400, "{\"error\":\"syntax\"}"), OK), "a 400 from the application is still a finding");
        });

        Harness.test("a character is interesting when it and its escape are answered differently, twice over", () -> {
            InterestingInput.Finding f = InterestingInput.judge("'", OK, OK, FAILED, OK, FAILED, OK);
            Expect.notNull(f, "found");
            Expect.equal(f.character(), "'", "the character");
            Expect.isTrue(f.detail().contains("500"), "the difference is said: " + f.detail());
        });

        Harness.test("nothing is found when the character and its escape are answered alike", () -> {
            Expect.isNull(InterestingInput.judge("'", OK, OK, OK, OK, OK, OK), "boring");
            Expect.isNull(InterestingInput.judge("'", OK, OK, FAILED, FAILED, FAILED, FAILED), "both fail: the character is not the cause");
        });

        Harness.test("nothing is found when the answers do not repeat, the page is not steady, or a firewall refused", () -> {
            Pollution.Shape other = json(200, "{\"x\":1}");
            Expect.isNull(InterestingInput.judge("'", OK, OK, FAILED, OK, other, OK), "the character was answered two ways");
            Expect.isNull(InterestingInput.judge("'", OK, OK, OK, FAILED, OK, other), "the escape was answered two ways");
            Expect.isNull(InterestingInput.judge("'", OK, json(200, "{\"a\":1}"), FAILED, OK, FAILED, OK), "the page is not steady");
            Pollution.Shape blocked = Pollution.shape(403, "text/html", "<html><body>Blocked</body></html>");
            Expect.isNull(InterestingInput.judge("'", OK, OK, blocked, OK, blocked, OK), "403 on the character");
            Expect.isNull(InterestingInput.judge("'", OK, OK, OK, Pollution.shape(429, "text/plain", "slow"), OK, Pollution.shape(429, "text/plain", "slow")), "429 on the escape");
            Expect.isNull(InterestingInput.judge("'", OK, OK, null, OK, FAILED, OK), "an answer that never came");
        });

        Harness.test("a backslash that changes the answer for any character says nothing about this one", () -> {
            Expect.isFalse(InterestingInput.backslashMatters(OK, OK), "plain text and its escape alike: go on");
            Expect.isTrue(InterestingInput.backslashMatters(OK, FAILED), "a backslash that is refused or read on its own");
            Expect.isTrue(InterestingInput.backslashMatters(null, OK), "an answer that never came: do not go on");
        });
    }
}
