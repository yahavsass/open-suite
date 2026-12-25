package opensuite.gate;

import org.parosproxy.paros.core.scanner.AbstractAppParamPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.core.scanner.Plugin;
import org.parosproxy.paros.network.HttpMessage;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/**
 * An audit check for interesting input handling: a character that the application seems to read as more than text. See
 * {@link InterestingInput} for how a character is told apart from its escape, and why one response says nothing.
 *
 * <p>Not at the lowest attack strength. At medium, five characters, and at high or more, ten. Each costs four requests, and
 * the point costs three more (the original again, and plain text and its escape, to know that a backslash is not the cause
 * everywhere), so the rule is the most costly of the audit's own, and is left out when asked to be quick.
 */
public class InterestingInputScanRule extends AbstractAppParamPlugin {

    /** The rule's number. Outside those of the engine's own rules. */
    public static final int ID = 100102;

    @Override public int getId() { return ID; }

    @Override public String getName() { return "Interesting input handling"; }

    @Override public String getDescription() {
        return "The application answered a character differently from the same character written as an escape (a backslash before it), "
                + "every time, where plain text and its escape were answered alike. The application seems to read that character as more than "
                + "text. That is not a vulnerability by itself; it says where to look: the character may close a string in a query, start a "
                + "template, or be written back into a script, and each takes a probe of its own. A page whose content depends on what was searched for, such as a list of results, can answer "
                + "a character differently without reading it as code.";
    }

    @Override public String getSolution() {
        return "Treat every value as text where it is used: pass values to a query as parameters, encode them for the place they are written "
                + "to, and do not read them as code.";
    }

    @Override public String getReference() {
        return "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/";
    }

    @Override public int getRisk() { return Alert.RISK_INFO; }

    @Override public int getCategory() { return Category.INJECTION; }

    @Override public int getCweId() { return 20; }

    @Override public int getWascId() { return 20; }

    @Override public String[] getDependency() { return null; }

    private static String word() {
        StringBuilder sb = new StringBuilder("zq");
        ThreadLocalRandom r = ThreadLocalRandom.current();
        for (int i = 0; i < 8; i++) sb.append((char) ('a' + r.nextInt(26)));
        return sb.toString();
    }

    /** How hard the audit is asked to look, as the number {@link InterestingInput#characters} takes. */
    private int level() {
        Plugin.AttackStrength s = getAttackStrength();
        return s == Plugin.AttackStrength.LOW ? 0 : s == Plugin.AttackStrength.MEDIUM || s == Plugin.AttackStrength.DEFAULT ? 1 : 2;
    }

    /** The response to the original request with {@code value} in the point, as a shape, or null when it could not be had. */
    private Pollution.Shape send(String param, String value, HttpMessage[] kept, List<String> erase) {
        if (isStop()) return null;
        HttpMessage m = getNewMsg();
        setParameter(m, param, value);
        try { sendAndReceive(m, false); }
        catch (IOException e) { return null; }
        kept[0] = m;
        return Pollution.shape(m.getResponseHeader().getStatusCode(), m.getResponseHeader().getHeader("Content-Type"),
                m.getResponseBody().toString(), erase.toArray(new String[0]));
    }

    @Override public void scan(HttpMessage msg, String param, String value) {
        List<String> characters = InterestingInput.characters(level());
        if (characters.isEmpty()) return;
        HttpMessage[] last = new HttpMessage[1];
        // Steady is two answers now that agree: the stored one may have been had with other cookies or in another state.
        Pollution.Shape base = send(param, value, last, List.of());
        Pollution.Shape base2 = send(param, value, last, List.of());
        if (base == null || !base.sameAs(base2)) return;             // the page is not steady
        // A backslash before a letter: if that already changes the answer, the backslash is the cause, for every character.
        String w = word();
        InterestingInput.Pair letter = InterestingInput.pair("q", w);
        List<String> forLetter = InterestingInput.echoes("q", w);
        Pollution.Shape plain = send(param, value + letter.plain(), last, forLetter);
        Pollution.Shape escaped = send(param, value + letter.escaped(), last, forLetter);
        if (InterestingInput.backslashMatters(plain, escaped)) return;
        List<String> found = new ArrayList<>();
        HttpMessage evidence = null;
        String attack = null;
        for (String c : characters) {
            if (isStop()) return;
            String[] words = { word(), word() };
            List<String> erase = new ArrayList<>(InterestingInput.echoes(c, words[0]));
            erase.addAll(InterestingInput.echoes(c, words[1]));
            erase.sort((a, b) -> b.length() - a.length());
            InterestingInput.Pair one = InterestingInput.pair(c, words[0]), two = InterestingInput.pair(c, words[1]);
            Pollution.Shape plain1 = send(param, value + one.plain(), last, erase);
            HttpMessage sent = last[0];
            Pollution.Shape escaped1 = send(param, value + one.escaped(), last, erase);
            Pollution.Shape plain2 = send(param, value + two.plain(), last, erase);
            Pollution.Shape escaped2 = send(param, value + two.escaped(), last, erase);
            InterestingInput.Finding f = InterestingInput.judge(c, base, base2, plain1, escaped1, plain2, escaped2);
            if (f == null) continue;
            found.add(f.detail());
            if (evidence == null) { evidence = sent; attack = value + one.plain(); }
        }
        if (found.isEmpty()) return;
        newAlert().setConfidence(Alert.CONFIDENCE_LOW).setParam(param).setAttack(attack).setEvidence(attack == null ? null : attack.substring(Math.max(0, attack.length() - 11)))
                .setOtherInfo(String.join("; ", found) + ".").setMessage(evidence).raise();
    }
}
