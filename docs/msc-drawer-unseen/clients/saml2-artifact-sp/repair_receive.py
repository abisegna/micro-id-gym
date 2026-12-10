"""Harness repair of simplesamlphp/saml2 6.2.3 and 6.2.4, src/Binding/HTTPArtifact.php and src/SOAPClient.php, identical in both versions.
As released, HTTPArtifact::receive() cannot run: it builds the ArtifactResolve with the constructor arguments of an
older API (new Issuer(string), new Artifact(binary string), new ArtifactResolve(Artifact, null, Issuer, null, '2.0',
location)), which the typed value classes of 6.2.x reject (TypeError), and signs it with
SimpleSAML\\Module\\saml\\Message::addSign, which takes a saml2-legacy element. The repair replaces only the lines that
build and sign the ArtifactResolve: the request is built with the 6.2.x types and sent unsigned (the IdPs of the
harness do not require a signed ArtifactResolve). The handling of the ArtifactResponse, which GHSA-r7hw-jx6r-756g
and its fix (6.2.4) concern, is not changed. Usage: repair_receive.py TREE (idempotent)"""
import os, sys
p0 = os.path.join(sys.argv[1], 'vendor', 'simplesamlphp', 'saml2', 'src', 'Binding', 'HTTPArtifact.php')
p = p0; s = open(p).read()
if 'MSC harness repair' in s: print('already repaired', p); sys.exit()
old_issuer = "        $issuer = new Issuer($this->spMetadata->getString('entityid'));"
old_ar = "        $ar = new ArtifactResolve(new Artifact($artifact), null, $issuer, null, '2.0', $endpoint['Location']);"
old_sign = "        MSG::addSign($this->spMetadata, $idpMetadata, $ar); // Shoaib - moved from the SOAPClient."
for o in (old_issuer, old_ar, old_sign): assert s.count(o) == 1, o
s = s.replace(old_issuer, "        // MSC harness repair (repair_receive.py): 6.2.x types\n"
              "        $issuer = new Issuer(\\SimpleSAML\\SAML2\\Type\\SAMLStringValue::fromString($this->spMetadata->getString('entityid')));")
s = s.replace(old_ar, "        $ar = new ArtifactResolve(\\SimpleSAML\\XMLSchema\\Type\\IDValue::fromString('_' . bin2hex(random_bytes(16))),\n"
              "            new Artifact(\\SimpleSAML\\XMLSchema\\Type\\Base64BinaryValue::fromString(base64_encode($artifact))),\n"
              "            \\SimpleSAML\\SAML2\\Type\\SAMLDateTimeValue::fromDateTime(new \\DateTimeImmutable('now', new \\DateTimeZone('UTC'))),\n"
              "            $issuer, \\SimpleSAML\\SAML2\\Type\\SAMLAnyURIValue::fromString($endpoint['Location']));")
s = s.replace(old_sign, "        // MSC harness repair: MSG::addSign takes a saml2-legacy element; the ArtifactResolve is sent unsigned")
open(p, 'w').write(s); print('repaired', p)
# src/SOAPClient.php (identical in 6.2.3 and 6.2.4): the SoapClient options uri and location are value objects, where
# PHP's SoapClient takes strings; addSSLValidator calls a method that the 6.2.x message classes do not have;
# getSOAPFault queries the prefix env without binding it
p = os.path.join(sys.argv[1], 'vendor', 'simplesamlphp', 'saml2', 'src', 'SOAPClient.php')
s = open(p).read()
for o, n in (("            'uri' => $issuer?->getContent(),\n            'location' => $msg->getDestination(),",
              "            // MSC harness repair (repair_receive.py): strings for PHP's SoapClient\n"
              "            'uri' => (string) $issuer?->getContent(),\n            'location' => (string) $msg->getDestination(),"),
             ("        self::addSSLValidator($samlresponse, $context);",
              "        // MSC harness repair: addSSLValidator calls addValidator(), which the 6.2.x message classes do not have\n"
              "        // (Error); the TLS validator is not added"),
             ("            XPath::getXPath($soapMessage->firstChild),\n        );",
              "            // MSC harness repair: the query uses the prefix env, which getXPath binds only if the response uses it\n"
              "            (function ($n) { $xp = XPath::getXPath($n); $xp->registerNamespace('env', 'http://schemas.xmlsoap.org/soap/envelope/'); return $xp; })($soapMessage->firstChild),\n        );")):
    assert s.count(o) == 1, o
    s = s.replace(o, n)
open(p, 'w').write(s); print('repaired', p)
