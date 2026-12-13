require 'nokogiri'; require 'digest'; require 'base64'
DS='http://www.w3.org/2000/09/xmldsig#'; A='urn:oasis:names:tc:SAML:2.0:assertion'
doc=Nokogiri::XML(File.read('/in.xml'))
ns={'a'=>A,'ds'=>DS}
ass=doc.at_xpath('//a:Assertion',ns)
stored=ass.at_xpath('.//ds:Reference/ds:DigestValue',ns).text
sig=ass.at_xpath('./ds:Signature',ns); sig.remove
c14n=ass.canonicalize(Nokogiri::XML::XML_C14N_EXCLUSIVE_1_0)
dig=Base64.strict_encode64(Digest::SHA256.digest(c14n))
puts "stored  : #{stored}"
puts "computed: #{dig}"
puts "MATCH: #{stored==dig}"
