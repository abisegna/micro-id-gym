package migt;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Runs the passive tests of a MIG-L suite offline, with the unmodified MIG-T classes, over messages read from a file
 * instead of the Burp proxy history.
 *
 * Usage: java -cp mig-t-beta-jar-with-dependencies.jar:build migt.MigtOffline msg_def.json suite.json messages.json [messages2.json ...]
 *
 * Output on stdout: with one messages file {"test name": "pass" | "fail" | "not applicable", ...}; with several,
 * {"messages file": {...}, ...}. Tests are reported in suite order. MIG-T's own console output (warnings, stack
 * traces of exceptions it catches) goes to the file named by the environment variable MIGT_LOG, or is discarded.
 *
 * What this replaces of the Burp extension: the GUI reads the suite (Main.readJSONinput) and runs each passive test on
 * the messages of its session (ExecutePassives: res = test.execute(session.messages, messageTypes); a
 * ParsingException makes the test not applicable; the GUI shows "passed"/"failed" if test.applicable, else "not
 * applicable", Main.update_gui_test_results). This class does the same, with the messages built from raw bytes.
 */
public class MigtOffline {

    /** Builds an HTTPReqRes as Burp's helpers would (headers incl. first line, body offset, URL, service). */
    static HTTPReqRes toMessage(JSONObject m, int index) {
        byte[] req = m.isNull("request") ? null : m.getString("request").getBytes(StandardCharsets.UTF_8);
        byte[] resp = m.isNull("response") ? null : m.getString("response").getBytes(StandardCharsets.UTF_8);
        HTTPReqRes msg = new HTTPReqRes(req, resp);   // sets isRequest = isResponse = true
        msg.index = index;
        if (req != null) {
            msg.setHeaders(true, headers(req));
            msg.body_offset_req = bodyOffset(req);
            msg.setRequest_url(m.getString("url"));
            msg.setHost(m.getString("host"));
            msg.setPort(m.getInt("port"));
            msg.setProtocol(m.getString("protocol"));
        } else {
            msg.isRequest = false;       // exchange whose request is not in the trace
        }
        if (resp != null) {
            msg.setHeaders(false, headers(resp));
            msg.body_offset_resp = bodyOffset(resp);
        } else {
            msg.isResponse = false;      // request never answered in the trace
        }
        return msg;
    }

    static int bodyOffset(byte[] raw) {
        String s = new String(raw, StandardCharsets.ISO_8859_1);
        int i = s.indexOf("\r\n\r\n");
        return i < 0 ? raw.length : i + 4;
    }

    static List<String> headers(byte[] raw) {
        String s = new String(raw, StandardCharsets.UTF_8);
        int i = s.indexOf("\r\n\r\n");
        String head = i < 0 ? s : s.substring(0, i);
        return new ArrayList<>(Arrays.asList(head.split("\r\n")));
    }

    static List<HTTPReqRes> readMessages(String path) throws Exception {
        JSONObject o = new JSONObject(new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8));
        JSONArray arr = o.getJSONArray("messages");
        List<HTTPReqRes> res = new ArrayList<>();
        for (int i = 0; i < arr.length(); i++) res.add(toMessage(arr.getJSONObject(i), i));
        return res;
    }

    static Map<String, String> run(String msgDef, JSONObject suite, String messagesPath) throws Exception {
        Map<String, String> out = new LinkedHashMap<>();
        List<HTTPReqRes> messages = readMessages(messagesPath);
        JSONArray tests = suite.getJSONArray("tests");
        for (int i = 0; i < tests.length(); i++) {
            // fresh message types and test for every run: MIG-T objects keep state (variables, results, op values)
            List<MessageType> types = Tools.readMsgTypesFromJson(msgDef);
            Test t = new Test(tests.getJSONObject(i).getJSONObject("test"), types);
            boolean res = false;
            try {
                res = t.execute(messages, types);
            } catch (ParsingException e) {
                t.applicable = false;
            }
            t.success = res;
            out.put(t.getName(), t.applicable ? (t.success ? "pass" : "fail") : "not applicable");
        }
        return out;
    }

    static String q(String s) {
        return JSONObject.quote(s);
    }

    static String toJson(Map<String, String> m, String indent) {
        StringBuilder b = new StringBuilder("{");
        int k = 0;
        for (Map.Entry<String, String> e : m.entrySet()) {
            b.append(k++ == 0 ? "\n" : ",\n").append(indent).append("  ").append(q(e.getKey())).append(": ").append(q(e.getValue()));
        }
        return b.append("\n").append(indent).append("}").toString();
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.err.println("usage: MigtOffline msg_def.json suite.json messages.json [messages.json ...]");
            System.exit(2);
        }
        PrintStream stdout = System.out;
        String log = System.getenv("MIGT_LOG");
        PrintStream sink = new PrintStream(log != null ? new FileOutputStream(log, true) : OutputStream.nullOutputStream(), true);
        System.setOut(sink);
        System.setErr(sink);

        String msgDef = new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8);
        JSONObject suite = new JSONObject(new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8));
        StringBuilder b = new StringBuilder();
        if (args.length == 3) {
            b.append(toJson(run(msgDef, suite, args[2]), ""));
        } else {
            b.append("{");
            for (int i = 2; i < args.length; i++) {
                sink.println("=== " + args[i]);
                b.append(i == 2 ? "\n" : ",\n").append("  ").append(q(args[i])).append(": ")
                        .append(toJson(run(msgDef, suite, args[i]), "  "));
            }
            b.append("\n}");
        }
        stdout.println(b);
        stdout.flush();
    }
}
