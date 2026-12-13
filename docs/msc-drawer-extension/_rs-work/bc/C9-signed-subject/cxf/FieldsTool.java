package eu.fbk.msclogger;
/** Prints the fields that the Logger derives from one Base64 SAML message (file given), one "key<TAB>value" per line. */
public class FieldsTool {
    public static void main(String[] a) throws Exception {
        String b64 = new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(a[0])), "UTF-8");
        for (java.util.Map.Entry<String, String> e : Saml.fields(b64, false).entrySet()) System.out.println(e.getKey() + "\t" + e.getValue());
    }
}
