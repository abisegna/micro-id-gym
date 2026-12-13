package eu.fbk.msclogger.conformance;

import eu.fbk.msclogger.Json;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Phase 4, conformance derivation: compares an observed run (the enriched events logged by MSC Logger 2, one JSON
 * object per line) against a reference model of the protocol, and reports every deviation.
 *
 * Checks: (i) completeness, every reference transition is matched by an observed event; (ii) order preservation,
 * matched events occur in the reference order; (iii) absence of unauthorized transitions, every observed event is
 * matched, auxiliary, or reported (unknown label, duplicate, wrong actor pair, unclassified anomalous event, error);
 * (iv) field constraints, required fields, expected values and locations on each matched transition, plus single-
 * and cross-event constraints. A labeled event that failed relevance filtering (e.g. a token request without the
 * expected client authentication header) is matched to its transition and reported as malformed, not as missing.
 *
 * Sessions: the events of a capture are first split into login sessions, correlated by the state of the
 * authorization request (a new state opens a session), by the authorization code (a callback or token request carrying a code
 * issued in a session belongs to it), and by the request-response link of the logger; events without a correlator
 * belong to the only open session, or are left unbound and reported if several are open (see {@link Sessions}).
 * Each session is then checked on its own.
 *
 * Matching within a session is linear: each observed event is matched to the first not yet matched reference
 * transition with the same label. A repetition of the first transition with the same values, before the second
 * transition is observed (e.g. a reloaded authorization request), is accepted as a retry. Other branches and loops
 * are not supported.
 *
 * Constraints are three-valued: pass, fail, or not evaluable. An equality constraint fails if its field is missing
 * from an observed transition while the field it is compared with is present (e.g. a callback without the state
 * that the Client sent); it is not evaluable if a transition is not observed or the compared field is missing.
 *
 * Usage: java -cp msc-logger-2.jar eu.fbk.msclogger.conformance.Checker model.json run1.jsonl [run2.jsonl ...]
 *        [--json report.json]
 */
public final class Checker {

    /** One deviation. {@code code} is a stable identifier, e.g. "missing:T4", "constraint:C3". */
    public static final class Violation {
        public final String code, check, message;
        Violation(String code, String check, String message) { this.code = code; this.check = check; this.message = message; }
        Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("code", code); m.put("check", check); m.put("message", message);
            return m;
        }
    }

    private final Map<String, Object> model;
    private final List<Map<String, Object>> transitions;
    private final List<String> auxiliary;
    private final List<Map<String, Object>> constraints;

    @SuppressWarnings("unchecked")
    public Checker(Map<String, Object> model) {
        this.model = model;
        this.transitions = (List<Map<String, Object>>) (List<?>) model.getOrDefault("transitions", new ArrayList<>());
        this.auxiliary = new ArrayList<>();
        for (Object o : (List<Object>) model.getOrDefault("auxiliary", new ArrayList<>())) auxiliary.add(String.valueOf(o));
        this.constraints = (List<Map<String, Object>>) (List<?>) model.getOrDefault("constraints", new ArrayList<>());
    }

    @SuppressWarnings("unchecked")
    public static Checker load(Path p) throws java.io.IOException {
        return new Checker((Map<String, Object>) Json.parse(new String(Files.readAllBytes(p), StandardCharsets.UTF_8)));
    }

    @SuppressWarnings("unchecked")
    public static List<Map<String, Object>> readRun(Path p) throws java.io.IOException {
        List<Map<String, Object>> events = new ArrayList<>();
        for (String line : Files.readAllLines(p, StandardCharsets.UTF_8))
            if (!line.trim().isEmpty()) events.add((Map<String, Object>) Json.parse(line));
        return events;
    }

    /**
     * The state of the first transition of the session was issued by the Client: an earlier event of the session,
     * outside the model (the redirection of the Client that starts the login), carries the same state. Without this
     * evidence, a second authorization request with another state may be the first one edited in the browser.
     */
    private boolean issuedByClient(List<Map<String, Object>> session) {
        if (transitions.isEmpty()) return false;
        Object first = transitions.get(0).get("label");
        List<String> seen = new ArrayList<>();
        for (Map<String, Object> e : session) {
            String st = value(e, "state");
            if (first.equals(e.get("label"))) return st != null && seen.contains(st);
            boolean modelLabel = false;
            for (Map<String, Object> tr : transitions) if (tr.get("label").equals(e.get("label"))) modelLabel = true;
            if (st != null && !modelLabel) seen.add(st);
        }
        return false;
    }

    /** Constraint outcomes of the last call to {@link #check}: id -> "pass", "fail" or "not evaluable: reason". */
    public final List<Map<String, Object>> evaluations = new ArrayList<>();
    /** Number of sessions found by the last call to {@link #check}. */
    public int sessions;
    /** Session of each event in the last call to {@link #check}: 1-based index, or 0 if the event was left unbound. */
    public final List<Integer> assignment = new ArrayList<>();
    private final List<String> unboundLabels = new ArrayList<>();
    /** The events of the session being checked, for the fields of a response ("Tn.@response.X"). */
    private List<Map<String, Object>> sessionEvents = new ArrayList<>();
    /** Sessions of the last call to {@link #check} that were abandoned after the first transition (1-based). */
    public final List<Integer> abandoned = new ArrayList<>();
    private boolean onlyFirstMatched;

    /** Splits the capture into sessions and checks each of them; codes are not prefixed, messages are. */
    public List<Violation> check(List<Map<String, Object>> events) {
        events = redirections(pushed(events));
        evaluations.clear();
        abandoned.clear();
        assignment.clear();
        unboundLabels.clear();
        boolean presentation = model.get("presentation") instanceof Map;
        if (presentation && transitions.isEmpty()) {
            // a model of the token presentation only: there is no login to split into sessions or to match
            sessions = 0;
            for (int i = 0; i < events.size(); i++) assignment.add(0);
            return presentations(events);
        }
        Sessions.Result split = Sessions.split(events, transitions);
        List<List<Map<String, Object>>> ss = split.sessions;
        sessions = ss.size();
        for (int a : split.assignment) assignment.add(a + 1);
        List<Violation> v = new ArrayList<>();
        for (Map<String, Object> e : split.unbound) {
            String label = String.valueOf(e.get("label"));
            unboundLabels.add(label);
            v.add(new Violation("unbound:" + label, "sessions", label + " (" + e.get("src") + " -> " + e.get("dst")
                    + ") carries no correlator while several sessions are open: its session cannot be determined"));
        }
        for (int s = 0; s < ss.size(); s++) {
            int mark = evaluations.size();
            List<Violation> vs = checkSession(ss.get(s), ss.size() > 1 ? s + 1 : 0);
            if (s < ss.size() - 1 && onlyFirstMatched && split.unbound.isEmpty()
                    && vs.stream().allMatch(x -> x.code.startsWith("missing:"))
                    && issuedByClient(ss.get(s)) && issuedByClient(ss.get(s + 1))) {
                // an attempt abandoned after the authorization request, followed by a new one: not a deviation
                while (evaluations.size() > mark) evaluations.remove(evaluations.size() - 1);
                abandoned.add(s + 1);
                continue;
            }
            if (ss.size() == 1) v.addAll(vs);
            else for (Violation x : vs) v.add(new Violation(x.code, x.check, "session " + (s + 1) + ": " + x.message));
        }
        if (presentation) v.addAll(presentations(events));
        return v;
    }

    /**
     * Token presentation: the requests of the capture in which a token of the flow is presented to the party that
     * consumes it (the fields "presented_token.*" recorded by the Logger), each with its response. They are checked
     * on their own, outside the login sessions, so that a capture with no login (only the request to the protected
     * resource and its response) is checked as one that follows a login.
     *
     * The model declares "presentation": "to" (the consuming actor; absent = any), "via" (accepted carriers, e.g.
     * "bearer", "cookie:JWT"; absent = any), "paths" (request paths of the protected resource, exact or prefix with
     * '*'; absent = any), "required" (true: a capture without a presentation is reported, "missing:presentation"),
     * and when a response serves the resource: "servedStatus" (regular expression on the status, default 2xx),
     * "deniedLocation" (a response whose Location matches it is a denial, e.g. a redirection to the login page) and
     * "deniedFields" (a response carrying one of them is a denial; default: error) and "deniedValues" (a map from a
     * response field to a regular expression: a response in which the field matches is a denial, e.g.
     * {"grpc-status": "[1-9]\\d*"} for a gRPC call, whose HTTP status is 200 also when the call is refused).
     *
     * Constraints, evaluated on every presentation (fail if one presentation fails):
     *   "presented": the "field" of the token ("presented_token.aud", ...) has one of the "values" (with
     *       "multiValued": true, one of its comma-separated values has), has none of the values of "not" (compared
     *       without case), or, with neither, is present. "valuesFrom" (instead of "values") names a list field of the
     *       "presentation" block, e.g. "allowedAlgorithms"; if that list is absent or empty the constraint is not
     *       evaluable (never violated). A missing field fails if "missing" is "fail" and is not
     *       evaluable otherwise; a value listed in "notEvaluable" (e.g. the signature status "unverifiable") is not
     *       evaluable; a token that is not a readable JWT (opaque, encrypted) is not evaluable.
     *       "coversFrom" (instead of "values") names a map of the "presentation" block from a request path (exact, or
     *       a prefix ending with '*', optionally preceded by the method) to a space-delimited list: the field, read
     *       as a space-delimited list, must contain every element required for the path of the presentation (e.g.
     *       "requiredScopes" with the field "presented_token.scope"). A presentation to a path with no entry is not
     *       evaluated; an absent or empty map makes the constraint not evaluable.
     *   "notServedIfViolated": no presentation that violates one of the constraints in "violated" is answered with
     *       a response that serves the resource. Not evaluable if the response was not recorded.
     */
    @SuppressWarnings("unchecked")
    private List<Violation> presentations(List<Map<String, Object>> events) {
        List<Violation> v = new ArrayList<>();
        Map<String, Object> p = (Map<String, Object>) model.get("presentation");
        List<Object> via = p.get("via") instanceof List ? (List<Object>) p.get("via") : null;
        List<Object> paths = p.get("paths") instanceof List ? (List<Object>) p.get("paths") : null;
        List<Integer> found = new ArrayList<>();
        for (int i = 0; i < events.size(); i++) {
            Map<String, Object> e = events.get(i);
            if (value(e, "presented_token.format") == null) continue;
            if (p.get("to") != null && !String.valueOf(p.get("to")).equals(e.get("dst"))) continue;
            if (via != null && !via.contains(value(e, "presented_token.via"))) continue;
            if (paths != null) {
                String path = e.get("http") == null ? "" : path(String.valueOf(e.get("http")));
                boolean in = false;
                for (Object o : paths) {
                    String x = String.valueOf(o);
                    if (x.endsWith("*") ? path.startsWith(x.substring(0, x.length() - 1)) : x.equals(path)) in = true;
                }
                if (!in) continue;
            }
            found.add(i);
        }
        if (found.isEmpty() && Boolean.TRUE.equals(p.get("required")))
            v.add(new Violation("missing:presentation", "completeness", "no token presentation"
                    + (p.get("to") != null ? " to " + p.get("to") : "") + " was observed"));
        Map<Integer, List<String>> failedAt = new LinkedHashMap<>();   // event index -> constraints it violates
        List<String> unevaluable = new ArrayList<>();
        for (Map<String, Object> c : constraints) {
            if (!"presented".equals(c.get("type"))) continue;
            String id = (String) c.get("id"), f = (String) c.get("field");
            String name = f.startsWith("presented_token.") ? f.substring("presented_token.".length()) : f;
            List<Object> values = c.get("values") instanceof List ? (List<Object>) c.get("values") : null;
            List<Object> not = c.get("not") instanceof List ? (List<Object>) c.get("not") : null;
            List<Object> ne = c.get("notEvaluable") instanceof List ? (List<Object>) c.get("notEvaluable") : new ArrayList<>();
            if (c.get("valuesFrom") != null) {    // the values are a deployment field of the "presentation" block (e.g. "allowedAlgorithms")
                Object dv = p.get(String.valueOf(c.get("valuesFrom")));
                if (!(dv instanceof List) || ((List<?>) dv).isEmpty()) {   // empty-safe: an unset list is never "every value fails"
                    unevaluable.add(id);
                    record(0, id, "not evaluable", "the model configures no " + c.get("valuesFrom") + " in the presentation block");
                    continue;
                }
                values = (List<Object>) dv;
            }
            Map<String, Object> covers = null;    // "coversFrom": request path -> space-delimited values that the field must contain
            if (c.get("coversFrom") != null) {
                Object dv = p.get(String.valueOf(c.get("coversFrom")));
                if (!(dv instanceof Map) || ((Map<?, ?>) dv).isEmpty()) {
                    unevaluable.add(id);
                    record(0, id, "not evaluable", "the model configures no " + c.get("coversFrom") + " in the presentation block");
                    continue;
                }
                covers = (Map<String, Object>) dv;
            }
            int passed = 0, failed = 0;
            String why = "no token presentation observed";
            for (int i : found) {
                Map<String, Object> e = events.get(i);
                String where = "event " + (i + 1) + " (" + e.get("label") + ", " + e.get("http") + ", " + value(e, "presented_token.via") + ")";
                String format = value(e, "presented_token.format"), a = value(e, f);
                boolean about = name.equals("format") || name.equals("via");
                String fail = null;
                if (!"jwt".equals(format) && !about) { why = "the token presented in " + where + " is " + format + ", not a readable JWT"; continue; }
                if (a == null) {
                    if (!"fail".equals(c.get("missing"))) { why = "the token presented in " + where + " has no " + name; continue; }
                    fail = "the token presented in " + where + " has no " + name;
                } else if (ne.contains(a)) { why = name + " of the token presented in " + where + " is '" + a + "'"; continue; }
                else if (covers != null) {
                    String need = required(covers, e);
                    if (need == null) { why = "no " + c.get("coversFrom") + " entry for the request of " + where; continue; }
                    List<String> has = java.util.Arrays.asList(a.trim().split("\\s+")), lacks = new ArrayList<>();
                    for (String x : need.trim().split("\\s+")) if (!x.isEmpty() && !has.contains(x)) lacks.add(x);
                    if (!lacks.isEmpty()) fail = "expected " + name + " to cover '" + need + "' (" + c.get("coversFrom") + "); the token presented in "
                            + where + " has " + name + " = '" + a + "', without " + lacks;
                }
                else if (values != null) {
                    final String av = a;
                    boolean ok = values.stream().anyMatch(x -> String.valueOf(x).equals(av));
                    if (!ok && Boolean.TRUE.equals(c.get("multiValued")))
                        for (String part : a.split(",")) if (values.stream().anyMatch(x -> String.valueOf(x).equals(part))) ok = true;
                    if (!ok) fail = "expected " + name + " in " + values + "; the token presented in " + where + " has " + name + " = '" + a + "'";
                } else if (not != null) {
                    final String av = a;
                    if (not.stream().anyMatch(x -> String.valueOf(x).equalsIgnoreCase(av)))
                        fail = "expected " + name + " not in " + not + "; the token presented in " + where + " has " + name + " = '" + a + "'";
                }
                if (fail == null) { passed++; continue; }
                failed++;
                failedAt.computeIfAbsent(i, k -> new ArrayList<>()).add(id);
                v.add(new Violation("constraint:" + id, "constraints", id + " violated: " + fail));
                record(0, id, "fail", fail);
            }
            if (failed > 0) continue;
            if (passed > 0) record(0, id, "pass", name + " holds in " + passed + " presentation(s)");
            else { unevaluable.add(id); record(0, id, "not evaluable", why); }
        }
        String servedStatus = p.get("servedStatus") == null ? "2\\d\\d" : String.valueOf(p.get("servedStatus"));
        List<Object> deniedFields = p.get("deniedFields") instanceof List ? (List<Object>) p.get("deniedFields") : List.of("error");
        Map<String, Object> deniedValues = p.get("deniedValues") instanceof Map ? (Map<String, Object>) p.get("deniedValues") : null;
        for (Map<String, Object> c : constraints) {
            if (!"notServedIfViolated".equals(c.get("type"))) continue;
            String id = (String) c.get("id");
            List<Object> deps = c.get("violated") instanceof List ? (List<Object>) c.get("violated") : List.of(String.valueOf(c.get("violated")));
            int served = 0, denied = 0, unknown = 0;
            for (Map.Entry<Integer, List<String>> fa : failedAt.entrySet()) {
                List<String> which = new ArrayList<>();
                for (String x : fa.getValue()) if (deps.contains(x)) which.add(x);
                if (which.isEmpty()) continue;
                Map<String, Object> e = events.get(fa.getKey()), r = null;
                int ri = -1;
                Object ex = e.get("exchange");
                for (int k = 0; k < events.size() && r == null; k++)
                    if (ex != null && String.valueOf(ex).equals(String.valueOf(events.get(k).get("inResponseTo")))) { r = events.get(k); ri = k; }
                String http = r == null || r.get("http") == null ? "" : String.valueOf(r.get("http"));
                if (http.length() < 3) { unknown++; continue; }
                String loc = value(r, "Location");
                if (loc == null && http.contains(" -> ")) loc = http.substring(http.indexOf(" -> ") + 4);   // the Logger's summary of a redirection
                boolean ok = http.substring(0, 3).matches(servedStatus);
                if (ok && p.get("deniedLocation") != null && loc != null
                        && java.util.regex.Pattern.compile(String.valueOf(p.get("deniedLocation"))).matcher(loc).find()) ok = false;
                for (Object df : deniedFields) if (value(r, String.valueOf(df)) != null) ok = false;
                if (deniedValues != null)
                    for (Map.Entry<String, Object> dv : deniedValues.entrySet()) {
                        String fv = value(r, dv.getKey());
                        if (fv != null && fv.matches(String.valueOf(dv.getValue()))) ok = false;
                    }
                if (!ok) { denied++; continue; }
                served++;
                String detail = "expected no resource served after a presentation that violates " + which + "; observed the response "
                        + http.substring(0, 3) + " (event " + (ri + 1) + ") to event " + (fa.getKey() + 1) + " (" + e.get("label") + ", " + e.get("http") + ")";
                v.add(new Violation("constraint:" + id, "constraints", id + " violated: " + detail));
                record(0, id, "fail", detail);
            }
            if (served > 0) continue;
            if (found.isEmpty()) record(0, id, "not evaluable", "no token presentation observed");
            else if (denied == 0 && unknown > 0) record(0, id, "not evaluable", "the response to the violating presentation was not recorded");
            else if (denied > 0) record(0, id, "pass", denied + " violating presentation(s), none served");
            else if (unevaluable.containsAll(deps)) record(0, id, "not evaluable", deps + " are not evaluable");
            else record(0, id, "pass", "no presentation violates " + deps);
        }
        return v;
    }

    @SuppressWarnings("unchecked")
    private List<Violation> checkSession(List<Map<String, Object>> events, int session) {
        List<Violation> v = new ArrayList<>();
        sessionEvents = events;
        int n = transitions.size();
        Map<String, Object>[] matched = new Map[n];
        List<Integer> observedOrder = new ArrayList<>();
        List<int[]> repeats = new ArrayList<>();   // {transition index, event index} of each repeated occurrence
        Map<String, Map<String, Object>> followUps = new LinkedHashMap<>();   // exchange identifier -> accepted follow-up

        // ---- matching and (iii) unauthorized transitions -------------------------------------------------
        for (int i = 0; i < events.size(); i++) {
            Map<String, Object> e = events.get(i);
            String label = String.valueOf(e.get("label"));
            String where = "event " + (i + 1) + " (" + label + ", " + e.get("src") + " -> " + e.get("dst") + ")";
            boolean anomalous = Boolean.TRUE.equals(e.get("anomalous"));
            Map<String, Object> answered = e.get("inResponseTo") == null ? null : followUps.get(String.valueOf(e.get("inResponseTo")));
            if (answered != null && answered.get("response") instanceof Map && !Boolean.TRUE.equals(e.get("anomalous"))
                    && String.valueOf(((Map<String, Object>) answered.get("response")).get("label")).equals(label)
                    && holds((Map<String, Object>) answered.get("response"), e)) continue;   // the response to a follow-up
            Map<String, Object> fu = followUp(e, matched);
            if (fu != null) {
                if (e.get("exchange") != null) followUps.put(String.valueOf(e.get("exchange")), fu);
                continue;
            }
            boolean modelLabel = false;
            for (Map<String, Object> tr : transitions) if (tr.get("label").equals(label)) modelLabel = true;
            if (anomalous && !modelLabel && !auxiliary.contains(label) && outsideProtocol(e)) continue;
            if (anomalous && !modelLabel && !auxiliary.contains(label)) {
                // unknown endpoint, or a message that could not be labeled: an unauthorized transition
                v.add(new Violation("unexpected:anomalous", "unauthorized", where + " failed relevance filtering: " + e.get("anomalies")));
                continue;
            }
            int t = -1;
            boolean knownLabel = false;
            for (int k = 0; k < n; k++) {
                if (!transitions.get(k).get("label").equals(label)) continue;
                knownLabel = true;
                if (matched[k] == null) { t = k; break; }
            }
            if (t >= 0) {
                Map<String, Object> tr = transitions.get(t);
                if (!tr.get("src").equals(e.get("src")) || !tr.get("dst").equals(e.get("dst"))) {
                    v.add(new Violation("unexpected:actors:" + tr.get("id"), "unauthorized", where + " has actors different from "
                            + tr.get("id") + " (" + tr.get("src") + " -> " + tr.get("dst") + ")"));
                    continue;
                }
                matched[t] = e;
                observedOrder.add(t);
                if (anomalous)        // the transition occurred, but its message is malformed
                    v.add(new Violation("malformed:" + tr.get("id"), "fields", where + " matches " + tr.get("id")
                            + " but failed relevance filtering: " + e.get("anomalies")));
            } else if (knownLabel && n > 1 && transitions.get(0).get("label").equals(label) && matched[1] == null
                    && sameMetadata(matched[0], e)) {
                // a repetition of the first transition with the same values before the second: a retry, not a deviation
            } else if (knownLabel) {
                v.add(new Violation("unexpected:duplicate:" + label, "unauthorized", where + " repeats a transition already matched"));
                for (int k = 0; k < n; k++) if (transitions.get(k).get("label").equals(label)) { repeats.add(new int[]{k, i}); break; }
            } else if (!auxiliary.contains(label)) {
                v.add(new Violation("unexpected:" + label, "unauthorized", where + " is not in the reference model"));
            }
        }

        // ---- (i) completeness ------------------------------------------------------------------------------
        for (int k = 0; k < n; k++) {
            if (matched[k] != null) continue;
            if (session > 0 && unboundLabels.contains(String.valueOf(transitions.get(k).get("label")))) {
                record(session, String.valueOf(transitions.get(k).get("id")), "not evaluable", "an unbound " + transitions.get(k).get("label") + " may belong to this session");
                continue;   // not reported as missing: the unbound message may be the one of this session
            }
            v.add(new Violation("missing:" + transitions.get(k).get("id"), "completeness",
                    transitions.get(k).get("id") + " (" + transitions.get(k).get("label") + ") was not observed"));
        }

        // ---- (ii) order preservation ------------------------------------------------------------------------
        for (int a = 0; a < observedOrder.size(); a++)
            for (int b = a + 1; b < observedOrder.size(); b++)
                if (observedOrder.get(a) > observedOrder.get(b)) {
                    String ta = (String) transitions.get(observedOrder.get(b)).get("id");
                    String tb = (String) transitions.get(observedOrder.get(a)).get("id");
                    v.add(new Violation("order:" + ta + "<" + tb, "order", tb + " was observed before " + ta));
                }

        // ---- (iv) fields of each matched transition -------------------------------------------------------
        for (int k = 0; k < n; k++) {
            if (matched[k] == null) continue;
            Map<String, Object> tr = transitions.get(k);
            String id = (String) tr.get("id");
            Map<String, Object> md = (Map<String, Object>) matched[k].getOrDefault("metadata", new LinkedHashMap<>());
            for (Object f : (List<Object>) tr.getOrDefault("required", new ArrayList<>()))
                if (!md.containsKey(String.valueOf(f)))
                    v.add(new Violation("field:" + id + "." + f, "fields", id + " lacks the required field " + f));
            List<Object> ci = (List<Object>) model.getOrDefault("caseInsensitive", new ArrayList<>());
            for (Map.Entry<String, Object> ev : ((Map<String, Object>) tr.getOrDefault("values", new LinkedHashMap<>())).entrySet()) {
                Object got = md.containsKey(ev.getKey()) ? ((Map<String, Object>) md.get(ev.getKey())).get("value") : null;
                boolean same = got == null || (ci.contains(ev.getKey())
                        ? String.valueOf(got).equalsIgnoreCase(String.valueOf(ev.getValue()))
                        : String.valueOf(got).equals(String.valueOf(ev.getValue())));
                if (!same)
                    v.add(new Violation("value:" + id + "." + ev.getKey(), "fields", id + "." + ev.getKey() + " is '" + got
                            + "', expected '" + ev.getValue() + "'"));
            }
            Map<String, Object> locs = new LinkedHashMap<>((Map<String, Object>) tr.getOrDefault("locations", new LinkedHashMap<>()));
            // locations that depend on another field of the run, e.g. the response mode requested in T1
            for (Object alt : (List<Object>) tr.getOrDefault("alternativeLocations", new ArrayList<>())) {
                Map<String, Object> al = (Map<String, Object>) alt;
                Map<String, Object> when = (Map<String, Object>) al.get("when");
                if (when != null && String.valueOf(when.get("value")).equals(field(matched, String.valueOf(when.get("field")))))
                    locs.putAll((Map<String, Object>) al.get("locations"));
            }
            for (Map.Entry<String, Object> el : locs.entrySet()) {
                Object got = md.containsKey(el.getKey()) && !Boolean.TRUE.equals(((Map<String, Object>) md.get(el.getKey())).get("pushed"))
                        ? ((Map<String, Object>) md.get(el.getKey())).get("location") : null;
                if (got != null && !String.valueOf(got).equals(String.valueOf(el.getValue())))
                    v.add(new Violation("location:" + id + "." + el.getKey(), "fields", id + "." + el.getKey() + " is carried in "
                            + got + ", expected " + el.getValue()));
            }
        }

        // ---- (iv) single- and cross-event constraints --------------------------------------------------------
        List<String> violatedConstraints = new ArrayList<>();
        List<String> unevaluable = new ArrayList<>();
        for (Map<String, Object> c : constraints) {
            String id = (String) c.get("id");
            String type = (String) c.get("type");
            if (type.equals("absentIfViolated")) continue;               // evaluated after the others
            String fa = (String) c.get("field");
            String a = fa != null && fa.endsWith(".@path") ? requestPath(matched, fa) : (fa == null || fa.indexOf('.') < 0 ? null : field(matched, fa));
            String status, detail;
            if (type.equals("equal")) {
                String fb = (String) c.get("other");
                String b = field(matched, fb);
                if (c.get("map") instanceof Map && b != null) {
                    // the value that the other field stands for, declared in the model (e.g. the entity ID of the IdP
                    // whose single sign-on service received the AuthnRequest)
                    Object m = ((Map<String, Object>) c.get("map")).get(b);
                    b = m == null ? null : String.valueOf(m);
                }
                if ("path".equals(c.get("compare"))) { a = path(a); b = path(b); }
                if (fa.endsWith(".@path") && a == null) { status = "not evaluable"; detail = "the request line of " + fa.substring(0, fa.indexOf('.')) + " was not recorded"; }
                else if (observed(matched, fa) && !observed(matched, fb) && a != null && !a.isEmpty()
                        && Boolean.TRUE.equals(c.get("failIfOtherUnobserved")) && !unboundPending(fb, session)
                        && !seenBefore(events, matched[index(fa.substring(0, fa.indexOf('.')))], fa.substring(fa.indexOf('.') + 1), a)) {
                    // the value was not issued in this capture: no earlier message, of the model or not, carries it
                    status = "fail"; detail = "observed " + fa + " = '" + a + "'; no " + fb.substring(0, fb.indexOf('.'))
                            + " and no earlier message of the capture carries this value";
                }
                else if (!observed(matched, fa) || !observed(matched, fb)) { status = "not evaluable"; detail = "a transition was not observed"; }
                else if (b == null && a != null && !a.isEmpty()) { status = "fail"; detail = "expected " + fa + " = " + fb + "; observed " + fa + " = '" + a + "', " + fb + " missing"; }
                else if (b == null) { status = "not evaluable"; detail = fb + " is missing"; }
                else if (a == null && Boolean.TRUE.equals(c.get("optional"))) { status = "not evaluable"; detail = fa + " is missing"; }
                else if (a == null) { status = "fail"; detail = "expected " + fa + " = " + fb + "; observed " + fa + " missing, " + fb + " = '" + b + "'"; }
                else if (a.equals(b)) { status = "pass"; detail = fa + " = " + fb; }
                else { status = "fail"; detail = "expected " + fa + " = " + fb + "; observed " + fa + " = '" + a + "', " + fb + " = '" + b + "'"; }
            } else if (type.equals("verifiedIfPresent")) {
                // a claim that the Client relies on only if the IdP asserts it verified, e.g. the email of an ID Token
                // (OIDC Core, Section 5.1: email_verified); not evaluable if the claim is absent
                String vf = (String) c.get("verified");
                String vv = field(matched, vf);
                if (!observed(matched, fa)) { status = "not evaluable"; detail = "a transition was not observed"; }
                else if (a == null) { status = "not evaluable"; detail = fa + " is missing"; }
                else if ("true".equals(vv)) { status = "pass"; detail = vf + " = true"; }
                else { status = "fail"; detail = "observed " + fa + " = '" + a + "' with " + vf + " = " + (vv == null ? "missing" : "'" + vv + "'"); }
            } else if (type.equals("precededBy")) {
                // a callback that answers a flow of this browser: an earlier message of the session was exchanged with
                // the party that the first transition is sent to (RFC 6749, Section 10.12; OIDC Core 3.1.2.7)
                int t = index(fa);
                String actor = (String) c.get("actor");
                // "via": only the messages exchanged between the actor and this party count (e.g. the browser's
                // messages with the AS, not the Client's own back-channel requests to the AS such as discovery)
                String via = (String) c.get("via");
                if (t < 0 || matched[t] == null) { status = "not evaluable"; detail = fa + " was not observed"; }
                else if (unboundPending(transitions.get(0).get("id") + ".x", session)) { status = "not evaluable"; detail = "an unbound message may belong to this session"; }
                else {
                    boolean found = false;
                    for (Map<String, Object> e : events) {
                        if (e == matched[t]) break;
                        if ((actor.equals(e.get("src")) && (via == null || via.equals(e.get("dst"))))
                                || (actor.equals(e.get("dst")) && (via == null || via.equals(e.get("src"))))) { found = true; break; }
                    }
                    if (found) { status = "pass"; detail = "a message exchanged with " + actor + " precedes " + fa; }
                    else { status = "fail"; detail = "observed " + fa + " with no earlier message of the session exchanged" + (via == null ? "" : " by " + via) + " with " + actor; }
                }
            } else if (type.equals("signedByTrusted")) {
                int t = index(fa);
                status = signature(t < 0 ? null : matched[t], c);
                detail = status.substring(status.indexOf(':') + 1).trim();
                status = status.substring(0, status.indexOf(':'));
            } else if (type.equals("present")) {
                // v3: a field that the deployment requires (e.g. the signature of an AuthnRequest of an SP that signs
                // its requests, SAML Metadata AuthnRequestsSigned)
                if (!observed(matched, fa)) { status = "not evaluable"; detail = "a transition was not observed"; }
                else if (a == null || a.isEmpty()) { status = "fail"; detail = "observed " + fa.substring(0, fa.indexOf('.')) + " without " + fa.substring(fa.indexOf('.') + 1); }
                else { status = "pass"; detail = fa + " present"; }
            } else if (type.equals("pattern")) {
                // v3: the value has the syntax that the standard requires (e.g. a PKCE code_verifier, RFC 7636,
                // Section 4.1: 43-128 characters of [A-Za-z0-9-._~])
                if (!observed(matched, fa)) { status = "not evaluable"; detail = "a transition was not observed"; }
                else if (a == null) { status = "not evaluable"; detail = fa + " is missing"; }
                else if (a.matches((String) c.get("regex"))) { status = "pass"; detail = fa + " matches " + c.get("regex"); }
                else { status = "fail"; detail = "observed " + fa + " = '" + a + "', which does not match " + c.get("regex"); }
            } else if (type.equals("subsetOf")) {
                // v3: every space-separated value of the field is one of the declared values (e.g. the scopes
                // registered for the client)
                List<Object> vals = (List<Object>) c.get("values");
                if (!observed(matched, fa)) { status = "not evaluable"; detail = "a transition was not observed"; }
                else if (a == null) { status = "not evaluable"; detail = fa + " is missing"; }
                // "ifEmpty": "notEvaluable": a deployment list that the model leaves empty is unknown, not "nothing allowed"
                else if (vals.isEmpty() && "notEvaluable".equals(c.get("ifEmpty"))) { status = "not evaluable"; detail = "the model declares no values for " + id; }
                else {
                    List<String> extra = new ArrayList<>();
                    // "consider": only these values are checked (e.g. openid, whose ID Token the AS must not issue)
                    List<Object> only = (List<Object>) c.get("consider");
                    for (String x : a.trim().split("\\s+"))
                        if (!x.isEmpty() && (only == null || only.contains(x)) && vals.stream().noneMatch(y -> String.valueOf(y).equals(x))) extra.add(x);
                    if (extra.isEmpty()) { status = "pass"; detail = fa + " within " + vals; }
                    else { status = "fail"; detail = "expected " + fa + " within " + vals + "; observed '" + a + "' (" + String.join(", ", extra) + " not registered)"; }
                }
            } else if (type.equals("oneOf")) {
                // v3: "compare": "url" compares the URL without query and fragment (the redirect target of a Location)
                if ("url".equals(c.get("compare")) && a != null) { int q = a.indexOf('?'), h = a.indexOf('#'); int cut = q >= 0 ? q : h; if (h >= 0 && h < cut) cut = h; if (cut >= 0) a = a.substring(0, cut); }
                final String av = a;
                List<Object> vals = (List<Object>) c.get("values");
                if (!observed(matched, fa)) { status = "not evaluable"; detail = "a transition was not observed"; }
                else if (a == null) { status = "not evaluable"; detail = fa + " is missing"; }
                else if (vals.stream().anyMatch(x -> String.valueOf(x).equals(av))) { status = "pass"; detail = fa + " in " + vals; }
                else { status = "fail"; detail = "expected " + fa + " in " + vals + "; observed '" + a + "'"; }
            } else if (type.equals("singleUse") || type.equals("maxAge") || type.equals("clientAuthenticated") || type.equals("boundToClient") || type.equals("issued")) {
                String[] r = grantRule(c, events, matched);
                status = r[0]; detail = r[1];
            } else continue;
            record(session, id, status, detail);
            if (status.equals("fail")) {
                violatedConstraints.add(id);
                v.add(new Violation("constraint:" + id, "constraints", id + " violated: " + detail));
            } else if (status.equals("not evaluable")) unevaluable.add(id);
        }
        for (Map<String, Object> c : constraints) {
            if (!"absentIfViolated".equals(c.get("type"))) continue;
            String id = (String) c.get("id"), tr = (String) c.get("transition"), dep = (String) c.get("violated");
            int t = index(tr);
            String status, detail;
            String also = violatedConstraints.contains(dep) ? alsoObserved(events, matched, c, dep) : null;
            if (violatedConstraints.contains(dep) && t >= 0 && matched[t] != null) {
                status = "fail"; detail = "expected no " + tr + " in a run in which " + dep + " is violated; observed " + tr
                        + position(events, matched, t, dep);
                v.add(new Violation("constraint:" + id, "constraints", id + " violated: " + detail));
            } else if (also != null) {
                status = "fail"; detail = "expected no " + tr + " and no access granted in a run in which " + dep + " is violated; observed " + also;
                v.add(new Violation("constraint:" + id, "constraints", id + " violated: " + detail));
            } else if (unevaluable.contains(dep)) { status = "not evaluable"; detail = dep + " is not evaluable"; }
            else { status = "pass"; detail = violatedConstraints.contains(dep) ? "no " + tr + " observed" : dep + " holds"; }
            record(session, id, status, detail);
        }
        checkRepeats(events, matched, repeats, v, session);
        onlyFirstMatched = n > 1 && matched[0] != null;
        for (int k = 1; k < n; k++) if (matched[k] != null) onlyFirstMatched = false;
        return v;
    }

    /**
     * Requirements on how the authorization server answers the use of a grant, evaluated on every request of the
     * session with the label of the transition (also the repeated ones and the follow-ups), each with its response.
     * A request is answered successfully if its response has the label of the transition "response".
     *   "singleUse" ("field": "T4.code"): fails if two requests carrying the same value of the field are both answered
     *       successfully (RFC 6749, Section 4.1.2: a code used more than once MUST be denied).
     *   "maxAge" ("field": "T4.code", "issuedIn": "T2", "seconds"): fails if a request sent more than "seconds" after
     *       the message that issued the value is answered successfully. Not evaluable without the two timestamps.
     *   "clientAuthenticated" ("request": label and values of the requests concerned, "as": "T4", "anyOf": the fields
     *       that carry a client credential): if the request of transition "as" carries one of the fields (the client
     *       has credentials), fails if a request concerned that carries none of them is answered successfully. Not
     *       evaluable if the client did not authenticate in "as" (a public client) or no such request is observed.
     *       With "clients" (a deployment list: the client identifiers that were issued credentials) instead of "as":
     *       fails if a request concerned of one of those clients (its client_id) that carries none of the fields, or
     *       carries them empty, is answered successfully; the request of the transition itself is one of them. Not
     *       evaluable if the list is empty or no request of a listed client is observed.
     *   "boundToClient" ("field": the name of a grant, e.g. "refresh_token" or "device_code", "request": label and
     *       values of the requests that present it): the grant is presented by the client it was issued to. The grant
     *       was issued by the first earlier response of the session that carries the same value, to the client of the
     *       request that this response answers; the client of a request is its authenticated_client, otherwise its
     *       client_id. Fails if a request of another client is answered successfully. Not evaluable if no request
     *       presents a grant issued in the capture, or the two clients are not recorded.
     *   "issued" ("field": the name of a grant, e.g. "device_code", "request": label and values of the requests that
     *       present it, "issuedBy": optional label of the responses that issue it): the grant presented is one that the
     *       capture saw issued. Fails if a request that presents a value carried by no earlier response of the capture
     *       (with the label "issuedBy", if given) is answered successfully. Not evaluable if no request presents the grant.
     *       The capture is assumed to hold the flow from its start: a grant issued before the capture began looks invented.
     * Returns {status, detail}.
     */
    @SuppressWarnings("unchecked")
    private String[] grantRule(Map<String, Object> c, List<Map<String, Object>> events, Map<String, Object>[] matched) {
        String type = (String) c.get("type");
        int rt = index(String.valueOf(c.get("response")));
        if (rt < 0) return new String[]{"not evaluable", "the model has no transition " + c.get("response")};
        String okLabel = String.valueOf(transitions.get(rt).get("label"));
        if (type.equals("boundToClient")) {
            String name = String.valueOf(c.get("field"));
            Map<String, Object> spec = (Map<String, Object>) c.getOrDefault("request", new LinkedHashMap<>());
            int seen = 0, foreign = 0;
            for (int i = 0; i < events.size(); i++) {
                Map<String, Object> e = events.get(i);
                String val = value(e, name);
                if (!String.valueOf(spec.get("label")).equals(String.valueOf(e.get("label"))) || !holds(spec, e) || val == null || val.isEmpty()) continue;
                Map<String, Object> issuedTo = null;
                int issuedBy = -1;
                for (int k = 0; k < i && issuedTo == null; k++) {
                    Map<String, Object> r = events.get(k);
                    if (r.get("inResponseTo") == null || !val.equals(value(r, name))) continue;
                    for (Map<String, Object> q : events)
                        if (q.get("exchange") != null && String.valueOf(q.get("exchange")).equals(String.valueOf(r.get("inResponseTo")))) { issuedTo = q; issuedBy = k; break; }
                }
                String owner = issuedTo == null ? null : client(issuedTo), user = client(e);
                if (owner == null || user == null) continue;
                seen++;
                if (owner.equals(user)) continue;
                foreign++;
                int r = answer(events, e, okLabel);
                if (r >= 0) return new String[]{"fail", "expected no " + okLabel + " for a " + name + " presented by a client other than the one it was issued to; observed event "
                        + (i + 1) + " (" + e.get("label") + ", client '" + user + "') answered by event " + (r + 1) + " (" + okLabel + "); the " + name
                        + " was issued in event " + (issuedBy + 1) + " to client '" + owner + "'"};
            }
            if (seen == 0) return new String[]{"not evaluable", "no request presents a " + name + " issued in the capture to a recorded client"};
            return new String[]{"pass", foreign > 0 ? foreign + " request(s) by another client, none answered with " + okLabel
                    : seen + " request(s), each by the client the " + name + " was issued to"};
        }
        if (type.equals("issued")) {
            String name = String.valueOf(c.get("field"));
            Map<String, Object> spec = (Map<String, Object>) c.getOrDefault("request", new LinkedHashMap<>());
            Object by = c.get("issuedBy");
            int seen = 0, unknown = 0;
            for (int i = 0; i < events.size(); i++) {
                Map<String, Object> e = events.get(i);
                String val = value(e, name);
                if (!String.valueOf(spec.get("label")).equals(String.valueOf(e.get("label"))) || !holds(spec, e) || val == null || val.isEmpty()) continue;
                seen++;
                boolean issued = false;
                for (int k = 0; k < i && !issued; k++) {
                    Map<String, Object> r = events.get(k);
                    if (r.get("inResponseTo") != null && (by == null || String.valueOf(by).equals(String.valueOf(r.get("label")))) && val.equals(value(r, name))) issued = true;
                }
                if (issued) continue;
                unknown++;
                int r = answer(events, e, okLabel);
                if (r >= 0) return new String[]{"fail", "expected no " + okLabel + " for a " + name + " that no earlier " + (by == null ? "response" : by) + " of the capture carries; observed event "
                        + (i + 1) + " (" + e.get("label") + ") answered by event " + (r + 1) + " (" + okLabel + ")"};
            }
            if (seen == 0) return new String[]{"not evaluable", "no request presents a " + name};
            return new String[]{"pass", unknown > 0 ? unknown + " request(s) with a " + name + " not issued in the capture, none answered with " + okLabel
                    : seen + " request(s), each with a " + name + " issued in the capture"};
        }
        if (type.equals("clientAuthenticated") && c.get("clients") instanceof List) {
            List<Object> clients = (List<Object>) c.get("clients"), creds = (List<Object>) c.getOrDefault("anyOf", new ArrayList<>());
            if (clients.isEmpty()) return new String[]{"not evaluable", "the model declares no client that was issued credentials"};
            Map<String, Object> spec = (Map<String, Object>) c.getOrDefault("request", new LinkedHashMap<>());
            int seen = 0, refused = 0;
            for (int i = 0; i < events.size(); i++) {
                Map<String, Object> e = events.get(i);
                String id = value(e, "client_id");
                if (!String.valueOf(spec.get("label")).equals(String.valueOf(e.get("label"))) || !holds(spec, e) || id == null || !clients.contains(id)) continue;
                seen++;
                boolean with = false;
                for (Object f : creds) { String cv = value(e, String.valueOf(f)); if (cv != null && !cv.isEmpty()) with = true; }
                if (with) continue;
                int r = answer(events, e, okLabel);
                if (r >= 0) return new String[]{"fail", "expected no " + okLabel + " for a request without client authentication from client '" + id
                        + "', which was issued credentials; observed event " + (i + 1) + " (" + e.get("label") + ", none of " + creds + ") answered by event " + (r + 1) + " (" + okLabel + ")"};
                refused++;
            }
            if (seen == 0) return new String[]{"not evaluable", "no such request of a client in " + clients + " observed"};
            return new String[]{"pass", refused > 0 ? refused + " request(s) without client authentication, none answered with " + okLabel
                    : seen + " request(s), all with client authentication"};
        }
        if (type.equals("clientAuthenticated")) {
            int at = index(String.valueOf(c.get("as")));
            if (at < 0 || matched[at] == null) return new String[]{"not evaluable", "a transition was not observed"};
            List<Object> creds = (List<Object>) c.getOrDefault("anyOf", new ArrayList<>());
            String had = null;
            for (Object f : creds) if (had == null && value(matched[at], String.valueOf(f)) != null) had = String.valueOf(f);
            if (had == null) return new String[]{"not evaluable", "the client sent no credential in " + c.get("as") + " (" + creds + "): not a client that authenticates"};
            Map<String, Object> spec = (Map<String, Object>) c.getOrDefault("request", new LinkedHashMap<>());
            int seen = 0, refused = 0;
            for (int i = 0; i < events.size(); i++) {
                Map<String, Object> e = events.get(i);
                if (e == matched[at] || !String.valueOf(spec.get("label")).equals(String.valueOf(e.get("label"))) || !holds(spec, e)) continue;
                seen++;
                boolean with = false;
                for (Object f : creds) if (value(e, String.valueOf(f)) != null) with = true;
                if (with) continue;
                int r = answer(events, e, okLabel);
                if (r >= 0) return new String[]{"fail", "expected no " + okLabel + " for a request without client authentication from a client that authenticated in "
                        + c.get("as") + " (" + had + "); observed event " + (i + 1) + " (" + e.get("label") + ", none of " + creds + ") answered by event " + (r + 1) + " (" + okLabel + ")"};
                refused++;
            }
            if (seen == 0) return new String[]{"not evaluable", "no such request observed"};
            return new String[]{"pass", refused > 0 ? refused + " request(s) without client authentication, none answered with " + okLabel
                    : seen + " request(s), all with client authentication"};
        }
        String fa = (String) c.get("field");
        int t = index(fa.substring(0, fa.indexOf('.')));
        String name = fa.substring(fa.indexOf('.') + 1);
        if (t < 0 || matched[t] == null) return new String[]{"not evaluable", "a transition was not observed"};
        String label = String.valueOf(transitions.get(t).get("label"));
        if (type.equals("singleUse")) {
            Map<String, Integer> first = new LinkedHashMap<>();   // value -> event index of its first successful use
            int uses = 0;
            for (int i = 0; i < events.size(); i++) {
                Map<String, Object> e = events.get(i);
                String val = value(e, name);
                if (!label.equals(String.valueOf(e.get("label"))) || val == null || val.isEmpty()) continue;
                uses++;
                int r = answer(events, e, okLabel);
                if (r < 0) continue;
                if (first.containsKey(val)) return new String[]{"fail", "expected no " + okLabel + " for a " + name + " already used; observed event " + (i + 1)
                        + " (" + label + ") answered by event " + (r + 1) + " (" + okLabel + ") after the use in event " + (first.get(val) + 1)};
                first.put(val, i);
            }
            if (uses == 0) return new String[]{"not evaluable", fa + " is missing"};
            return new String[]{"pass", uses > first.size() ? "a repeated " + name + " was not answered with " + okLabel : "each " + name + " was used once"};
        }
        // maxAge
        int it = index(String.valueOf(c.get("issuedIn")));
        if (it < 0 || matched[it] == null) return new String[]{"not evaluable", "a transition was not observed"};
        long limit = c.get("seconds") instanceof Number ? ((Number) c.get("seconds")).longValue() : 600;
        String issued = value(matched[it], name);
        long t0 = time(matched[it]);
        if (t0 <= 0) return new String[]{"not evaluable", "no time recorded for " + c.get("issuedIn")};
        int checked = 0, late = 0;
        for (int i = 0; i < events.size(); i++) {
            Map<String, Object> e = events.get(i);
            String val = value(e, name);
            if (!label.equals(String.valueOf(e.get("label"))) || val == null || (issued != null && !issued.equals(val))) continue;
            long t1 = time(e);
            if (t1 <= 0) continue;
            checked++;
            long age = (t1 - t0) / 1000;
            if (age <= limit) continue;
            late++;
            int r = answer(events, e, okLabel);
            if (r >= 0) return new String[]{"fail", "expected no " + okLabel + " for a " + name + " presented more than " + limit + " s after it was issued; observed event "
                    + (i + 1) + " (" + label + ") " + age + " s after " + c.get("issuedIn") + ", answered by event " + (r + 1) + " (" + okLabel + ")"};
        }
        if (checked == 0) return new String[]{"not evaluable", "no time recorded for " + fa};
        return new String[]{"pass", late > 0 ? late + " request(s) later than " + limit + " s, none answered with " + okLabel : name + " presented within " + limit + " s"};
    }

    /** The client of a request to the token endpoint: the one that authenticates it, otherwise the client_id it names. */
    private static String client(Map<String, Object> e) {
        String a = value(e, "authenticated_client");
        return a != null && !a.isEmpty() ? a : value(e, "client_id");
    }

    /** Index of the response to the request {@code e} if it has the given label, otherwise -1. */
    private static int answer(List<Map<String, Object>> events, Map<String, Object> e, String label) {
        Object ex = e.get("exchange");
        if (ex == null) return -1;
        for (int k = 0; k < events.size(); k++)
            if (String.valueOf(ex).equals(String.valueOf(events.get(k).get("inResponseTo"))) && label.equals(String.valueOf(events.get(k).get("label")))) return k;
        return -1;
    }

    private static long time(Map<String, Object> e) {
        return e.get("timestamp") instanceof Number ? ((Number) e.get("timestamp")).longValue() : 0;
    }

    /**
     * Further evidence that a party continued after a violation, declared on an absentIfViolated constraint:
     * "alsoTransitions" (e.g. the access to the application) and "alsoFields" carried by a later message that the
     * party "alsoFrom" sends (e.g. an access token returned to the browser). Null if none is observed.
     */
    @SuppressWarnings("unchecked")
    private String alsoObserved(List<Map<String, Object>> events, Map<String, Object>[] matched, Map<String, Object> c, String dep) {
        for (Object o : (List<Object>) c.getOrDefault("alsoTransitions", new ArrayList<>())) {
            int k = index(String.valueOf(o));
            if (k >= 0 && matched[k] != null) return o + position(events, matched, k, dep);
        }
        List<Object> fields = (List<Object>) c.getOrDefault("alsoFields", new ArrayList<>());
        if (fields.isEmpty()) return null;
        int d = -1;
        for (Map<String, Object> x : constraints)
            if (dep.equals(x.get("id")) && x.get("field") != null) {
                String f = (String) x.get("field");
                d = index(f.indexOf('.') < 0 ? f : f.substring(0, f.indexOf('.')));
            }
        boolean after = d < 0 || matched[d] == null;
        for (int i = 0; i < events.size(); i++) {
            Map<String, Object> e = events.get(i);
            if (d >= 0 && e == matched[d]) { after = true; continue; }
            if (!after || !String.valueOf(c.get("alsoFrom")).equals(e.get("src"))) continue;
            for (Object f : fields) if (value(e, String.valueOf(f)) != null) return f + " in event " + (i + 1) + " (" + e.get("label") + ", " + e.get("src") + " -> " + e.get("dst") + ")";
        }
        return null;
    }

    /**
     * SAML signature of the message of a transition (SAML Core, Section 5; SAML Profiles, Section 4.1.4.3): the document
     * holds one Assertion, a valid signature covers the Response or that Assertion, its certificate is one that the
     * model trusts for the Issuer ("trustedSigners": Issuer -> SHA-256 fingerprints), and no identity-bearing element
     * lies outside the signed element (XML signature wrapping). For a message of the HTTP-Redirect binding
     * (SAMLBinding), only the detached signature of the Response counts (SAML Bindings, Section 3.4.4.1).
     * Returns "status: detail".
     * Not evaluable if the transition was not observed, if the Logger did not analyse the signatures (captures made
     * before this analysis), or if the model declares no trusted signer.
     */
    @SuppressWarnings("unchecked")
    private String signature(Map<String, Object> e, Map<String, Object> c) {
        if (e == null) return "not evaluable: the transition was not observed";
        if (value(e, "SignatureAnalysis") == null) return "not evaluable: the capture has no signature analysis";
        Map<String, Object> trust = (Map<String, Object>) model.get("trustedSigners");
        if (trust == null) return "not evaluable: the model declares no trusted signer";
        String issuer = value(e, "Issuer"), count = value(e, "AssertionCount");
        // "scope": "response" (SAML 1.1 Browser/POST profile): the Response itself has to be signed and may hold several
        // Assertions, all inside the signed root; a signature of an Assertion alone does not satisfy the requirement
        boolean responseOnly = "response".equals(c.get("scope"));
        if (!responseOnly && !"1".equals(count) && !"encrypted".equals(value(e, "Assertion")))
            return "fail: the Response holds " + count + " Assertion elements, expected one";
        List<Object> fps = issuer == null || !(trust.get(issuer) instanceof List) ? new ArrayList<>() : (List<Object>) trust.get(issuer);
        // HTTP-Redirect (SAML Bindings, Section 3.4.4.1): the only signature of the Response is the detached one, over the
        // whole message; an XML-DSig element inside the message does not count for this binding
        boolean redirect = "HTTP-Redirect".equals(value(e, "SAMLBinding"));
        for (String[] p : new String[][]{{"Response", "root"}, {"Assertion", "assertion"}}) {
            if ((redirect || responseOnly) && p[0].equals("Assertion")) continue;
            if ("valid".equals(value(e, p[0] + "SignatureStatus")) && p[1].equals(value(e, p[0] + "SignatureCovers"))
                    && fps.contains(value(e, p[0] + "SignatureSigner"))) {
                String outside = value(e, "IdentityOutsideSignature");
                if (outside != null && !"0".equals(outside))
                    return "fail: signature wrapping, " + outside + " identity element(s) outside the signed " + p[0]
                            + " (SAML Core, Section 5.4.3)";
                return "pass: valid " + (redirect ? "detached (HTTP-Redirect) " : "") + "signature of the " + p[0]
                        + " by a certificate trusted for " + issuer;
            }
        }
        if (responseOnly)
            return "fail: no valid signature of the whole Response by a certificate trusted for Issuer '" + issuer
                    + "' (Response: " + value(e, "ResponseSignatureStatus") + ", covers " + value(e, "ResponseSignatureCovers") + ")";
        return "fail: no valid signature of the Response or of its Assertion by a certificate trusted for Issuer '" + issuer
                + "' (Response: " + value(e, "ResponseSignatureStatus") + ", Assertion: " + value(e, "AssertionSignatureStatus") + ")";
    }

    /** The path of a URL or of an HTTP request line, without query and fragment; null stays null. */
    /**
     * The entry of a "coversFrom" map that applies to the request e: keys are request paths, exact or a prefix ending
     * with '*', optionally preceded by the method ("GET /a/*"); the longest matching path wins and, at equal length, the entry with
     * the method. Null if none applies.
     */
    private static String required(Map<String, Object> map, Map<String, Object> e) {
        String http = e.get("http") == null ? "" : String.valueOf(e.get("http")).trim(), path = path(http);
        int sp = http.indexOf(' ');
        String method = sp > 0 && !http.startsWith("http") ? http.substring(0, sp) : "";
        if (path != null && path.indexOf('?') >= 0) path = path.substring(0, path.indexOf('?'));
        int best = -1;
        String need = null;
        for (Map.Entry<String, Object> m : map.entrySet()) {
            String k = m.getKey().trim();
            int ks = k.indexOf(' ');
            if (ks > 0) { if (!k.substring(0, ks).equalsIgnoreCase(method)) continue; k = k.substring(ks + 1).trim(); }
            boolean in = path != null && (k.endsWith("*") ? path.startsWith(k.substring(0, k.length() - 1)) : k.equals(path));
            int rank = 2 * k.length() + (ks > 0 ? 1 : 0);     // the longest path; at equal length, the entry with the method
            if (in && rank > best) { best = rank; need = String.valueOf(m.getValue()); }
        }
        return need;
    }

    private static String path(String u) {
        if (u == null) return null;
        String s = u.trim();
        int sp = s.indexOf(' ');
        if (sp > 0 && !s.startsWith("http")) s = s.substring(sp + 1);
        int sch = s.indexOf("://");
        if (sch >= 0) { int sl = s.indexOf('/', sch + 3); s = sl < 0 ? "/" : s.substring(sl); }
        int q = s.indexOf('?'); if (q >= 0) s = s.substring(0, q);
        int h = s.indexOf('#'); if (h >= 0) s = s.substring(0, h);
        return s;
    }

    /** "Tn.@path": the path of the request of transition Tn, from its HTTP request line. */
    private String requestPath(Map<String, Object>[] matched, String ref) {
        int t = index(ref.substring(0, ref.indexOf('.')));
        return t < 0 || matched[t] == null || matched[t].get("http") == null ? null : path(String.valueOf(matched[t].get("http")));
    }

    /**
     * Where the transition {@code t} of an absentIfViolated constraint was observed with respect to the transition
     * whose field violates the constraint {@code dep}: the report states that the party continued only when the
     * forbidden transition follows the violating one in the same session. The code of the deviation does not change.
     */
    private String position(List<Map<String, Object>> events, Map<String, Object>[] matched, int t, String dep) {
        int d = -1;
        for (Map<String, Object> c : constraints)
            if (dep.equals(c.get("id")) && c.get("field") != null) {
                String f = (String) c.get("field");
                d = index(f.indexOf('.') < 0 ? f : f.substring(0, f.indexOf('.')));
            }
        if (d < 0 || matched[d] == null) return "";
        int it = -1, id = -1;
        for (int i = 0; i < events.size(); i++) {
            if (events.get(i) == matched[t]) it = i;
            if (events.get(i) == matched[d]) id = i;
        }
        if (it < 0 || id < 0) return "";
        String b = transitions.get(d).get("id") + " (event " + (id + 1) + ")";
        return it > id ? " (event " + (it + 1) + "), after " + b + " in the same session"
                : " (event " + (it + 1) + "), before " + b + ": the trace does not show that the party continued after " + transitions.get(d).get("id");
    }

    /**
     * Repeated occurrences of a transition (reported as duplicates) are checked as the first one: required fields,
     * values and locations, and the constraints in which the transition is on the left. The right operand is the
     * authorization request issued by the Client (the first occurrence) when it refers to the first transition of
     * the model, and otherwise the latest occurrence of its transition before the repeated one. A constraint of type
     * absentIfViolated fails if its transition occurs after an occurrence that violates the constraint it depends on.
     */
    @SuppressWarnings("unchecked")
    private void checkRepeats(List<Map<String, Object>> events, Map<String, Object>[] matched, List<int[]> repeats,
                              List<Violation> v, int session) {
        List<Integer> violating = new ArrayList<>();   // event indexes of repeated occurrences that violate a constraint
        List<String> violatingIds = new ArrayList<>();
        for (int[] r : repeats) {
            int k = r[0], i = r[1];
            Map<String, Object> e = events.get(i), tr = transitions.get(k);
            String id = (String) tr.get("id"), where = "repeated " + id + " (event " + (i + 1) + ")";
            Map<String, Object> md = (Map<String, Object>) e.getOrDefault("metadata", new LinkedHashMap<>());
            if (Boolean.TRUE.equals(e.get("anomalous")))
                v.add(new Violation("malformed:" + id, "fields", where + " failed relevance filtering: " + e.get("anomalies")));
            for (Object f : (List<Object>) tr.getOrDefault("required", new ArrayList<>()))
                if (!md.containsKey(String.valueOf(f)))
                    v.add(new Violation("field:" + id + "." + f, "fields", where + " lacks the required field " + f));
            List<Object> ci = (List<Object>) model.getOrDefault("caseInsensitive", new ArrayList<>());
            for (Map.Entry<String, Object> ev : ((Map<String, Object>) tr.getOrDefault("values", new LinkedHashMap<>())).entrySet()) {
                Object got = md.containsKey(ev.getKey()) ? ((Map<String, Object>) md.get(ev.getKey())).get("value") : null;
                boolean same = got == null || (ci.contains(ev.getKey())
                        ? String.valueOf(got).equalsIgnoreCase(String.valueOf(ev.getValue()))
                        : String.valueOf(got).equals(String.valueOf(ev.getValue())));
                if (!same)
                    v.add(new Violation("value:" + id + "." + ev.getKey(), "fields", where + ": " + ev.getKey() + " is '" + got
                            + "', expected '" + ev.getValue() + "'"));
            }
            for (Map<String, Object> c : constraints) {
                String cid = (String) c.get("id"), type = (String) c.get("type"), fa = (String) c.get("field");
                if (fa == null || !fa.startsWith(id + ".")) continue;
                if (fa.contains("@") || c.containsKey("map") || c.containsKey("compare")) continue;   // checked on the first occurrence only
                String a = value(e, fa.substring(fa.indexOf('.') + 1)), detail = null;
                // "optionalRepeats": a repeated occurrence without the field is not evaluated either (as "optional" on the first)
                if (a == null && Boolean.TRUE.equals(c.get("optional")) && Boolean.TRUE.equals(c.get("optionalRepeats"))) continue;
                if (type.equals("equal")) {
                    String fb = (String) c.get("other");
                    int rt = index(fb.substring(0, fb.indexOf('.')));
                    Map<String, Object> ref = rt == 0 ? matched[0] : latestBefore(events, rt, i, matched);
                    String b = ref == null ? null : value(ref, fb.substring(fb.indexOf('.') + 1));
                    if (ref != null && (b != null ? (a == null || !a.equals(b)) : (a != null && !a.isEmpty())))
                        detail = "expected " + fa + " = " + fb + "; observed in " + where + " " + fa + " = "
                                + (a == null ? "missing" : "'" + a + "'") + ", " + fb + " = " + (b == null ? "missing" : "'" + b + "'");
                } else if (type.equals("oneOf") && a != null) {
                    List<Object> vals = (List<Object>) c.get("values");
                    if (vals.stream().noneMatch(x -> String.valueOf(x).equals(a)))
                        detail = "expected " + fa + " in " + vals + "; observed in " + where + " '" + a + "'";
                }
                if (detail != null) {
                    v.add(new Violation("constraint:" + cid, "constraints", cid + " violated: " + detail));
                    record(session, cid, "fail", detail);
                    violating.add(i); violatingIds.add(cid);
                }
            }
        }
        for (Map<String, Object> c : constraints) {
            if (!"absentIfViolated".equals(c.get("type"))) continue;
            if (index((String) c.get("transition")) < 0) continue;   // a transition that this model does not have (e.g. T6)
            String cid = (String) c.get("id"), label = String.valueOf(transitions.get(index((String) c.get("transition"))).get("label"));
            for (int j = 0; j < violating.size(); j++) {
                if (!violatingIds.get(j).equals(c.get("violated"))) continue;
                for (int x = violating.get(j) + 1; x < events.size(); x++)
                    if (label.equals(String.valueOf(events.get(x).get("label")))) {
                        String detail = "expected no " + c.get("transition") + " after an occurrence that violates " + c.get("violated")
                                + "; observed " + c.get("transition") + " (event " + (x + 1) + ")";
                        v.add(new Violation("constraint:" + cid, "constraints", cid + " violated: " + detail));
                        record(session, cid, "fail", detail);
                        x = events.size();
                    }
            }
        }
    }

    /**
     * A follow-up is an exchange that the model allows after a given transition and that is not part of the login,
     * e.g. a token request with grant_type=refresh_token after the token response (RFC 6749, Section 6). It is
     * declared in the model ("auxiliaryAfter"): the label of the request, the transition it follows, the values that
     * identify it, the fields it must carry and must not carry, their locations, and the label, required fields and
     * values of the response. The request is accepted only if that transition has been observed, it has the sender
     * and the receiver of the model transition with the same label, and all the declared checks hold; otherwise it
     * is checked as any other event (a repeated or malformed transition). With "onlyIfAnswered": true the request is a
     * follow-up only if its response is the declared one.
     */
    @SuppressWarnings("unchecked")
    private Map<String, Object> followUp(Map<String, Object> e, Map<String, Object>[] matched) {
        for (Map<String, Object> f : (List<Map<String, Object>>) (List<?>) model.getOrDefault("auxiliaryAfter", new ArrayList<>())) {
            if (!String.valueOf(f.get("label")).equals(String.valueOf(e.get("label")))) continue;
            int t = index(String.valueOf(f.get("after")));
            if (t < 0 || matched[t] == null) continue;
            boolean actors = false;
            for (Map<String, Object> tr : transitions)
                if (tr.get("label").equals(e.get("label")) && tr.get("src").equals(e.get("src")) && tr.get("dst").equals(e.get("dst"))) actors = true;
            if (!actors || !holds(f, e)) continue;
            if (Boolean.TRUE.equals(f.get("onlyIfAnswered")) && f.get("response") instanceof Map) {
                // a follow-up defined by its answer (e.g. a poll of the device grant answered authorization_pending,
                // RFC 8628, Section 3.5): the same request answered otherwise is checked as a transition
                Map<String, Object> rs = (Map<String, Object>) f.get("response"), got = null;
                for (Map<String, Object> r : sessionEvents)
                    if (e.get("exchange") != null && String.valueOf(e.get("exchange")).equals(String.valueOf(r.get("inResponseTo")))) { got = r; break; }
                if (got == null || !String.valueOf(rs.get("label")).equals(String.valueOf(got.get("label"))) || !holds(rs, got)) continue;
            }
            return f;
        }
        return null;
    }

    /** Values, required and forbidden fields, and locations declared in {@code spec} hold for the event. */
    @SuppressWarnings("unchecked")
    private boolean holds(Map<String, Object> spec, Map<String, Object> e) {
        Map<String, Object> md = (Map<String, Object>) e.getOrDefault("metadata", new LinkedHashMap<>());
        List<Object> ci = (List<Object>) model.getOrDefault("caseInsensitive", new ArrayList<>());
        for (Map.Entry<String, Object> ev : ((Map<String, Object>) spec.getOrDefault("values", new LinkedHashMap<>())).entrySet()) {
            String got = value(e, ev.getKey());
            if (got == null || !(ci.contains(ev.getKey()) ? got.equalsIgnoreCase(String.valueOf(ev.getValue())) : got.equals(String.valueOf(ev.getValue())))) return false;
        }
        for (Object r : (List<Object>) spec.getOrDefault("required", new ArrayList<>()))
            if (!md.containsKey(String.valueOf(r))) return false;
        for (Object r : (List<Object>) spec.getOrDefault("absent", new ArrayList<>()))
            if (md.containsKey(String.valueOf(r))) return false;
        for (Map.Entry<String, Object> el : ((Map<String, Object>) spec.getOrDefault("locations", new LinkedHashMap<>())).entrySet()) {
            Object got = md.get(el.getKey()) instanceof Map ? ((Map<String, Object>) md.get(el.getKey())).get("location") : null;
            if (got != null && !String.valueOf(got).equals(String.valueOf(el.getValue()))) return false;
        }
        return true;
    }

    private Map<String, Object> latestBefore(List<Map<String, Object>> events, int t, int before, Map<String, Object>[] matched) {
        Object label = transitions.get(t).get("label");
        for (int x = before - 1; x >= 0; x--) if (label.equals(events.get(x).get("label"))) return events.get(x);
        return matched[t];
    }

    @SuppressWarnings("unchecked")
    private static String value(Map<String, Object> e, String f) {
        Map<String, Object> md = (Map<String, Object>) e.getOrDefault("metadata", new LinkedHashMap<>());
        Object x = md.get(f);
        if (!(x instanceof Map)) return null;
        Object val = ((Map<String, Object>) x).get("value");
        return val == null ? null : String.valueOf(val);
    }

    private void record(int session, String id, String status, String detail) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (session > 0) m.put("session", session);
        m.put("id", id); m.put("status", status); m.put("detail", detail);
        evaluations.add(m);
    }

    /**
     * Pushed authorization requests (RFC 9126): when the model declares "pushedAuthorization" (labels of the pushed
     * request and of its response), an authorization request that carries a request_uri returned in the response to a
     * pushed request of the capture is checked with the parameters of that pushed request (Section 4: the request_uri
     * stands for them). The merged fields are marked as pushed, so that their location (the body of the pushed request)
     * is not compared with the location of the front-channel request, and the anomalies of the authorization request
     * for parameters now present are dropped. Without a matching pushed request the event is checked as captured.
     */
    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> pushed(List<Map<String, Object>> events) {
        Map<String, Object> par = (Map<String, Object>) model.get("pushedAuthorization");
        if (par == null || transitions.isEmpty()) return events;
        String reqLabel = String.valueOf(par.get("request")), resLabel = String.valueOf(par.get("response"));
        Map<String, Map<String, Object>> byExchange = new LinkedHashMap<>(), byUri = new LinkedHashMap<>();
        for (Map<String, Object> e : events)
            if (reqLabel.equals(String.valueOf(e.get("label"))) && e.get("exchange") != null) byExchange.put(String.valueOf(e.get("exchange")), e);
        for (Map<String, Object> e : events) {
            if (!resLabel.equals(String.valueOf(e.get("label"))) || e.get("inResponseTo") == null) continue;
            String uri = value(e, "request_uri");
            Map<String, Object> rq = byExchange.get(String.valueOf(e.get("inResponseTo")));
            if (uri != null && rq != null) byUri.put(uri, rq);
        }
        if (byUri.isEmpty()) return events;
        String t1 = String.valueOf(transitions.get(0).get("label"));
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> e : events) {
            String uri = t1.equals(String.valueOf(e.get("label"))) ? value(e, "request_uri") : null;
            Map<String, Object> rq = uri == null ? null : byUri.get(uri);
            if (rq == null) { out.add(e); continue; }
            Map<String, Object> m = new LinkedHashMap<>(e);
            Map<String, Object> md = new LinkedHashMap<>((Map<String, Object>) e.getOrDefault("metadata", new LinkedHashMap<>()));
            for (Map.Entry<String, Object> f : ((Map<String, Object>) rq.getOrDefault("metadata", new LinkedHashMap<>())).entrySet())
                if (!md.containsKey(f.getKey()) && f.getValue() instanceof Map) {
                    Map<String, Object> v = new LinkedHashMap<>((Map<String, Object>) f.getValue());
                    v.put("pushed", true);
                    md.put(f.getKey(), v);
                }
            m.put("metadata", md);
            List<Object> left = new ArrayList<>();
            for (Object a : (List<Object>) e.getOrDefault("anomalies", new ArrayList<>())) {
                String s = String.valueOf(a);
                if (!(s.startsWith("missing parameter ") && md.containsKey(s.substring("missing parameter ".length())))) left.add(a);
            }
            m.put("anomalies", left);
            m.put("anomalous", !left.isEmpty());
            out.add(m);
        }
        return out;
    }

    /**
     * Redirections: a transition that the model declares as a redirection ("redirect": true, e.g. the authorization
     * response, which the AS sends to the Client by redirecting the user agent) is not matched by a response whose
     * Location is an HTTP header and whose status is not 3xx: such a header does not send the user agent anywhere
     * (RFC 9110, Sections 10.2.2 and 15.4), so the event is checked under its generic label (Response or Error) and
     * not as the transition. A Location that the Logger took from the body (the URL that the page of the AS
     * navigates to, "redirectFields") is a redirection whatever the status. Events without a recorded status or
     * without a Location, and models without the flag, are left as captured.
     */
    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> redirections(List<Map<String, Object>> events) {
        List<String> labels = new ArrayList<>();
        for (Map<String, Object> tr : transitions)
            if (Boolean.TRUE.equals(tr.get("redirect"))) labels.add(String.valueOf(tr.get("label")));
        if (labels.isEmpty()) return events;
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> e : events) {
            String http = e.get("http") == null ? "" : String.valueOf(e.get("http"));
            boolean status = http.length() >= 3 && Character.isDigit(http.charAt(0)) && Character.isDigit(http.charAt(1))
                    && Character.isDigit(http.charAt(2)) && (http.length() == 3 || http.charAt(3) == ' ');
            Object loc = e.get("metadata") instanceof Map ? ((Map<String, Object>) e.get("metadata")).get("Location") : null;
            boolean header = loc instanceof Map && "header".equals(((Map<String, Object>) loc).get("location"));
            if (!labels.contains(String.valueOf(e.get("label"))) || !status || http.charAt(0) == '3' || !header
                    || e.get("genericLabel") == null) {
                out.add(e);
                continue;
            }
            Map<String, Object> m = new LinkedHashMap<>(e);
            m.put("label", e.get("genericLabel"));
            out.add(m);
        }
        return out;
    }

    /** An event before {@code at} carries {@code name} = {@code val}, e.g. the redirection of the Client that issued the state. */
    private boolean seenBefore(List<Map<String, Object>> events, Map<String, Object> at, String name, String val) {
        for (Map<String, Object> e : events) {
            if (e == at) return false;
            if (val.equals(value(e, name))) return true;
        }
        return false;
    }

    /** The transition of {@code ref} is missing from a session that an unbound message of its label may belong to. */
    private boolean unboundPending(String ref, int session) {
        int t = index(ref.substring(0, ref.indexOf('.')));
        return t >= 0 && session > 0 && unboundLabels.contains(String.valueOf(transitions.get(t).get("label")));
    }

    private boolean observed(Map<String, Object>[] matched, String ref) {
        int t = index(ref.substring(0, ref.indexOf('.')));
        return t >= 0 && matched[t] != null;
    }

    /** Protocol correlators and secrets: an event carrying one of them is never ignored as outside the protocol. */
    private static final List<String> PROTOCOL_FIELDS = List.of("state", "code", "access_token", "id_token",
            "refresh_token", "error", "client_secret", "client_assertion", "code_verifier");

    /**
     * An unlabeled event whose only anomaly is an endpoint outside the Endpoint List, and which carries no protocol
     * correlator or secret (e.g., the home page of the Client, a static resource), is outside the protocol: it is
     * treated as auxiliary, not as an unauthorized transition.
     */
    @SuppressWarnings("unchecked")
    private static boolean outsideProtocol(Map<String, Object> e) {
        Object an = e.get("anomalies");
        if (!(an instanceof List) || ((List<Object>) an).isEmpty()) return false;
        for (Object a : (List<Object>) an)
            if (!String.valueOf(a).startsWith("endpoint not in the Endpoint List")) return false;
        Map<String, Object> md = e.get("metadata") instanceof Map ? (Map<String, Object>) e.get("metadata") : Map.of();
        for (String f : PROTOCOL_FIELDS) {
            if (!md.containsKey(f)) continue;
            if (f.equals("error") && !REGISTERED_ERRORS.contains(fieldValue(md, f))) continue;   // e.g. a 404 page of the Client
            return false;
        }
        return true;
    }

    /**
     * Error codes of the OAuth Extensions Error Registry (RFC 6749, Section 11.4) and of the specifications that the
     * models use: an error field with another value, outside the Endpoint List, is a page of an application, not a
     * protocol error response (RFC 6749, Sections 4.1.2.1 and 5.2; OIDC Core 1.0, Section 3.1.2.6; RFC 6750; RFC 9126).
     */
    private static final List<String> REGISTERED_ERRORS = List.of("invalid_request", "unauthorized_client", "access_denied",
            "unsupported_response_type", "invalid_scope", "server_error", "temporarily_unavailable", "invalid_client",
            "invalid_grant", "unsupported_grant_type", "interaction_required", "login_required", "account_selection_required",
            "consent_required", "invalid_request_uri", "invalid_request_object", "request_not_supported",
            "request_uri_not_supported", "registration_not_supported", "invalid_token", "insufficient_scope",
            "invalid_target", "invalid_dpop_proof", "use_dpop_nonce", "authorization_pending", "slow_down", "expired_token");

    @SuppressWarnings("unchecked")
    private static String fieldValue(Map<String, Object> md, String f) {
        Object o = md.get(f);
        return o instanceof Map ? String.valueOf(((Map<String, Object>) o).get("value")) : String.valueOf(o);
    }

    /**
     * A retry repeats the first transition with the same values of the fields that the model uses for it (required
     * fields, expected values and locations, fields named in constraints); other captured fields, such as a
     * Cache-Control header added by a reload, do not make it a different request.
     */
    @SuppressWarnings("unchecked")
    private boolean sameMetadata(Map<String, Object> a, Map<String, Object> b) {
        if (a == null) return false;
        Map<String, Object> ma = (Map<String, Object>) a.getOrDefault("metadata", new LinkedHashMap<>());
        Map<String, Object> mb = (Map<String, Object>) b.getOrDefault("metadata", new LinkedHashMap<>());
        Map<String, Object> t0 = transitions.get(0);
        String id = String.valueOf(t0.get("id"));
        java.util.Set<String> fields = new java.util.LinkedHashSet<>();
        for (Object f : (List<Object>) t0.getOrDefault("required", new ArrayList<>())) fields.add(String.valueOf(f));
        fields.addAll(((Map<String, Object>) t0.getOrDefault("values", new LinkedHashMap<>())).keySet());
        fields.addAll(((Map<String, Object>) t0.getOrDefault("locations", new LinkedHashMap<>())).keySet());
        for (Map<String, Object> c : constraints)
            for (String k : new String[]{"field", "other"}) {
                Object r = c.get(k);
                if (r != null && String.valueOf(r).startsWith(id + ".")) fields.add(String.valueOf(r).substring(id.length() + 1));
            }
        for (String f : fields)
            if (!Json.write(ma.get(f)).equals(Json.write(mb.get(f)))) return false;
        return true;
    }

    private int index(String id) {
        for (int k = 0; k < transitions.size(); k++) if (transitions.get(k).get("id").equals(id)) return k;
        return -1;
    }

    /** Value of "Tn.field" in the observed run, or null if the transition or the field is absent. */
    @SuppressWarnings("unchecked")
    private String field(Map<String, Object>[] matched, String ref) {
        int dot = ref.indexOf('.');
        int t = index(ref.substring(0, dot));
        if (t < 0 || matched[t] == null) return null;
        String name = ref.substring(dot + 1);
        Map<String, Object> e = matched[t];
        if (name.startsWith("@response.")) {
            // "Tn.@response.X": the field X of the response to the request of Tn (e.g. the account that the Client
            // serves to the browser at the access to the application)
            e = null;
            Object ex = matched[t].get("exchange");
            for (Map<String, Object> r : sessionEvents)
                if (ex != null && String.valueOf(ex).equals(String.valueOf(r.get("inResponseTo")))) { e = r; break; }
            if (e == null) return null;
            name = name.substring("@response.".length());
        }
        Map<String, Object> md = (Map<String, Object>) e.getOrDefault("metadata", new LinkedHashMap<>());
        Object f = md.get(name);
        return f == null ? null : String.valueOf(((Map<String, Object>) f).get("value"));
    }

    public static void main(String[] args) throws Exception {
        Checker c = load(Paths.get(args[0]));
        String jsonOut = null;
        List<Object> all = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            if (args[i].equals("--json")) { jsonOut = args[++i]; continue; }
            List<Violation> v = c.check(readRun(Paths.get(args[i])));
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("run", args[i]);
            r.put("conforms", v.isEmpty());
            r.put("sessions", c.sessions);
            if (!c.abandoned.isEmpty()) r.put("abandoned", new ArrayList<Object>(c.abandoned));
            r.put("constraints", new ArrayList<Object>(c.evaluations));
            r.put("assignment", new ArrayList<Object>(c.assignment));
            List<Object> vs = new ArrayList<>();
            for (Violation x : v) vs.add(x.toMap());
            r.put("violations", vs);
            all.add(r);
            if (jsonOut == null || args.length <= 4) {
                System.out.println(args[i] + ": " + (v.isEmpty() ? "CONFORMS" : v.size() + " deviation(s)"));
                for (Violation x : v) System.out.println("  [" + x.check + "] " + x.message);
                for (Map<String, Object> ev : c.evaluations)
                    if ("not evaluable".equals(ev.get("status")))
                        System.out.println("  (not evaluable) " + (ev.containsKey("session") ? "session " + ev.get("session") + ": " : "")
                                + ev.get("id") + ": " + ev.get("detail"));
            }
        }
        if (jsonOut != null) Files.write(Paths.get(jsonOut), Json.write(all).getBytes(StandardCharsets.UTF_8));
    }
}
