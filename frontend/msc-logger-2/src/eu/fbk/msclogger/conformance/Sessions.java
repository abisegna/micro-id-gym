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
 * link written by the logger); (4) otherwise, if no more than one session is open (an open session has not yet
 * observed the last transition of the model), to that session, or to the latest one if none is open. If two or more
 * sessions are open, an event without correlators is left unbound, and so is the response to it: its session cannot
 * be determined, and the checker reports it, if it is a transition of the model, instead of attributing it. Finally,
 * an event outside the model that carries a state issued only later by an authorization request, such as the
 * redirection of the Client that starts the login, is moved to the session that the request opens, together with
 * the request it answers if that request carries no correlator. A new session is opened
 * only by the first transition of the model (the authorization request) carrying a state not seen before; other
 * messages never open a session, so that a forged or tampered state stays in the session it attacks, and a state
 * that a provider uses internally in its login pages does not split the run.
 */
final class Sessions {
    private Sessions() { }

    /** Sessions of a capture, the events left unbound, and the session of each event (index, or -1 if unbound). */
    static final class Result {
        final List<List<Map<String, Object>>> sessions = new ArrayList<>();
        final List<Map<String, Object>> unbound = new ArrayList<>();
        int[] assignment;
    }

    @SuppressWarnings("unchecked")
    static Result split(List<Map<String, Object>> events, List<Map<String, Object>> transitions) {
        Result res = new Result();
        res.assignment = new int[events.size()];
        String last = transitions.isEmpty() ? null : String.valueOf(transitions.get(transitions.size() - 1).get("label"));
        List<String> modelLabels = new ArrayList<>();
        for (Map<String, Object> t : transitions) modelLabels.add(String.valueOf(t.get("label")));
        String first = transitions.isEmpty() ? null : String.valueOf(transitions.get(0).get("label"));
        // the transition that issues the authorization code: the first one that requires a code
        String issuer = null;
        for (Map<String, Object> t : transitions)
            if (t.get("required") instanceof List && ((List<Object>) t.get("required")).contains("code")) { issuer = String.valueOf(t.get("label")); break; }
        List<List<Map<String, Object>>> sessions = res.sessions;
        final int UNBOUND = -2;
        Map<String, Integer> byState = new HashMap<>(), byCode = new HashMap<>(), byId = new HashMap<>();
        // states issued by the Client: carried by an event outside the model (its redirection to the authorization
        // endpoint) before an authorization request with the same state. If the capture contains such a redirection,
        // an authorization request whose state the Client never issued (e.g., edited in the browser) does not open a
        // new session: it stays in the session in progress, where the checker compares it with the Client's request.
        java.util.Set<String> issued = new java.util.HashSet<>(), t1States = new java.util.HashSet<>(), outside = new java.util.HashSet<>();
        for (Map<String, Object> e : events) {
            String st = value(e, "state"), lb = String.valueOf(e.get("label"));
            if (st == null) continue;
            if (lb.equals(first)) { if (outside.contains(st)) t1States.add(st); }
            else if (!modelLabels.contains(lb)) outside.add(st);
        }
        boolean clientRedirectCaptured = !t1States.isEmpty();
        int current = -1;
        for (int i = 0; i < events.size(); i++) {
            Map<String, Object> e = events.get(i);
            Map<String, Object> md = e.get("metadata") instanceof Map ? (Map<String, Object>) e.get("metadata") : new HashMap<>();
            String state = value(md, "state"), code = value(md, "code"), label = String.valueOf(e.get("label"));
            Object irt = e.get("inResponseTo");
            if (state != null && !modelLabels.contains(label)) issued.add(state);
            boolean opener = state != null && !byState.containsKey(state) && label.equals(first)
                    && (!clientRedirectCaptured || issued.contains(state) || current < 0);
            int s;
            if (state != null && byState.containsKey(state)) s = byState.get(state);
            else if (code != null && byCode.containsKey(code)) s = byCode.get(code);
            else if (opener && current >= 0 && sessions.get(current).stream().anyMatch(x -> first.equals(String.valueOf(x.get("label"))))) s = -1;
            else if (irt != null && byId.containsKey(String.valueOf(irt))) s = byId.get(String.valueOf(irt));
            else {
                List<Integer> open = new ArrayList<>();
                for (int k = 0; k < sessions.size(); k++)
                    if (sessions.get(k).stream().noneMatch(x -> String.valueOf(x.get("label")).equals(last))) open.add(k);
                if (open.size() >= 2) s = UNBOUND;
                else if (open.size() == 1) s = open.get(0);
                else s = current;
            }
            if (s == UNBOUND) {
                if (modelLabels.contains(label)) res.unbound.add(e);
                res.assignment[i] = -1;
                if (e.get("exchange") != null) byId.put(String.valueOf(e.get("exchange")), UNBOUND);
                continue;
            }
            if (s < 0) { sessions.add(new ArrayList<>()); s = sessions.size() - 1; }
            res.assignment[i] = s;
            sessions.get(s).add(e);
            if (opener) byState.put(state, s);
            if (code != null && label.equals(issuer)) byCode.putIfAbsent(code, s);   // only the issuer binds a code
            if (e.get("exchange") != null) byId.put(String.valueOf(e.get("exchange")), s);
            current = s;
        }
        // events outside the model carrying a state that an authorization request issued later: move them, and the
        // request they answer if it has no correlator, to the session that the authorization request opened
        Map<String, Integer> exchangeIndex = new HashMap<>();
        for (int i = 0; i < events.size(); i++)
            if (events.get(i).get("exchange") != null) exchangeIndex.put(String.valueOf(events.get(i).get("exchange")), i);
        for (int i = 0; i < events.size(); i++) {
            Map<String, Object> e = events.get(i);
            String state = value(e, "state");
            if (state == null || modelLabels.contains(String.valueOf(e.get("label"))) || !byState.containsKey(state)) continue;
            int target = byState.get(state);
            move(res, events, i, target);
            Object irt = e.get("inResponseTo");
            Integer req = irt == null ? null : exchangeIndex.get(String.valueOf(irt));
            if (req != null && value(events.get(req), "state") == null && value(events.get(req), "code") == null)
                move(res, events, req, target);
        }
        if (sessions.isEmpty()) sessions.add(new ArrayList<>());
        return res;
    }

    private static void move(Result res, List<Map<String, Object>> events, int i, int target) {
        int from = res.assignment[i];
        if (from == target) return;
        Map<String, Object> e = events.get(i);
        if (from >= 0) res.sessions.get(from).removeIf(x -> x == e);
        else res.unbound.removeIf(x -> x == e);
        // keep the order of the log inside the target session
        List<Map<String, Object>> s = res.sessions.get(target);
        int pos = 0;
        while (pos < s.size() && indexOf(events, s.get(pos)) < i) pos++;
        s.add(pos, e);
        res.assignment[i] = target;
    }

    private static int indexOf(List<Map<String, Object>> events, Map<String, Object> e) {   // by identity
        for (int k = 0; k < events.size(); k++) if (events.get(k) == e) return k;
        return -1;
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
