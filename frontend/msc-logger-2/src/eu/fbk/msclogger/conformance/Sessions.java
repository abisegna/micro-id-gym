package eu.fbk.msclogger.conformance;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Splits a capture into login sessions before the check.
 *
 * An event is assigned, in this order: (1) to the session in which its state was issued; (2) to the session in which
 * its authorization code was issued (only the transition that issues the code binds it, so that a code injected
 * into another message cannot move later messages to the wrong session); (3) for a response, to the session of its request (the inResponseTo
 * link written by the logger); (4) otherwise, to the session of the latest assigned event. A new session is opened
 * only by the first transition of the model (the authorization request) carrying a state not seen before; other
 * messages never open a session, so that a forged or tampered state stays in the session it attacks, and a state
 * that a provider uses internally in its login pages does not split the run.
 */
final class Sessions {
    private Sessions() { }

    @SuppressWarnings("unchecked")
    static List<List<Map<String, Object>>> split(List<Map<String, Object>> events, List<Map<String, Object>> transitions) {
        String first = transitions.isEmpty() ? null : String.valueOf(transitions.get(0).get("label"));
        // the transition that issues the authorization code: the first one that requires a code
        String issuer = null;
        for (Map<String, Object> t : transitions)
            if (t.get("required") instanceof List && ((List<Object>) t.get("required")).contains("code")) { issuer = String.valueOf(t.get("label")); break; }
        List<List<Map<String, Object>>> sessions = new ArrayList<>();
        Map<String, Integer> byState = new HashMap<>(), byCode = new HashMap<>(), byId = new HashMap<>();
        int current = -1;
        for (Map<String, Object> e : events) {
            Map<String, Object> md = e.get("metadata") instanceof Map ? (Map<String, Object>) e.get("metadata") : new HashMap<>();
            String state = value(md, "state"), code = value(md, "code"), label = String.valueOf(e.get("label"));
            Object irt = e.get("inResponseTo");
            boolean opener = state != null && !byState.containsKey(state) && label.equals(first);
            int s;
            if (state != null && byState.containsKey(state)) s = byState.get(state);
            else if (code != null && byCode.containsKey(code)) s = byCode.get(code);
            else if (opener && current >= 0 && sessions.get(current).stream().anyMatch(x -> first.equals(String.valueOf(x.get("label"))))) s = -1;
            else if (irt != null && byId.containsKey(String.valueOf(irt))) s = byId.get(String.valueOf(irt));
            else s = current;
            if (s < 0) { sessions.add(new ArrayList<>()); s = sessions.size() - 1; }
            sessions.get(s).add(e);
            if (opener) byState.put(state, s);
            if (code != null && label.equals(issuer)) byCode.putIfAbsent(code, s);   // only the issuer binds a code
            if (e.get("exchange") != null) byId.put(String.valueOf(e.get("exchange")), s);
            current = s;
        }
        if (sessions.isEmpty()) sessions.add(new ArrayList<>());
        return sessions;
    }

    @SuppressWarnings("unchecked")
    private static String value(Map<String, Object> md, String key) {
        if (md.containsKey("metadata") && md.get("metadata") instanceof Map) md = (Map<String, Object>) md.get("metadata");
        Object f = md.get(key);
        if (!(f instanceof Map)) return null;
        Object v = ((Map<String, Object>) f).get("value");
        return v == null ? null : String.valueOf(v);
    }
}
