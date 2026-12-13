require 'nokogiri'
require 'digest'
require 'base64'
puts "nokogiri: #{Nokogiri::VERSION}  libxml2: #{Nokogiri::VERSION_INFO['libxml']['loaded']}"
empty_hash = Base64.strict_encode64(Digest::SHA256.digest(""))
puts "sha256('')b64 = #{empty_hash}  (expect 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=)"

# element with a relative-namespace declaration xmlns:ns="1"
xml = %q{<root xmlns:example="1"><a ID="x"><b>hello</b></a></root>}
doc = Nokogiri::XML(xml)
node = doc.at_xpath('//*[@ID="x"]')
# exclusive c14n (xml-exc-c14n#), no comments
begin
  c = node.canonicalize(Nokogiri::XML::XML_C14N_EXCLUSIVE_1_0)
  puts "C14N result length=#{c.nil? ? 'nil' : c.length} empty?=#{c.to_s.empty?}"
  puts "C14N content=#{c.inspect[0,120]}"
  puts "digest(c14n)=#{Base64.strict_encode64(Digest::SHA256.digest(c.to_s))}"
rescue => e
  puts "C14N raised: #{e.class}: #{e.message}"
end
