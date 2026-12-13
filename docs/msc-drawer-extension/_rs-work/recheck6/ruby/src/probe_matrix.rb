require 'nokogiri'; require 'digest'; require 'base64'
xml = %q{<root xmlns:example="1"><a ID="x"><b>hello</b></a></root>}
doc = Nokogiri::XML(xml)
node = doc.at_xpath('//*[@ID="x"]')
li = Nokogiri::VERSION_INFO['libxml']['loaded']
begin
  c = node.canonicalize(Nokogiri::XML::XML_C14N_EXCLUSIVE_1_0)
  r = "returned len=#{c.to_s.length} empty?=#{c.to_s.empty?}"
rescue => e
  r = "RAISED #{e.class}"
end
puts "noko=#{Nokogiri::VERSION} libxml2=#{li} => #{r}"
