# Report how REXML vs Nokogiri see the assertions / IDs in /in.xml (parser-differential divergence probe).
require 'rexml/document'; require 'nokogiri'
A='urn:oasis:names:tc:SAML:2.0:assertion'; P='urn:oasis:names:tc:SAML:2.0:protocol'
xml=File.read('/in.xml')
puts "--- REXML ---"
begin
  rd=REXML::Document.new(xml)
  REXML::XPath.each(rd,'/p:Response/a:Assertion',{'p'=>P,'a'=>A}){|e| puts "assertion ID=#{e.attributes['ID']} NameID=#{REXML::XPath.first(e,'.//a:NameID',{'a'=>A})&.text}" }
  puts "all //*[@ID] ids: "+REXML::XPath.match(rd,'//*[@ID]').map{|e| e.attributes['ID']}.inspect
rescue=>e; puts "REXML ERR #{e.class}: #{e.message}"; end
puts "--- Nokogiri ---"
begin
  nd=Nokogiri::XML(xml){|c| c.options=Nokogiri::XML::ParseOptions::STRICT|Nokogiri::XML::ParseOptions::NONET}
  puts "errors: #{nd.errors.inspect[0,200]}"
  puts "internal_subset: #{nd.internal_subset.inspect}"
  nd.xpath('//a:Assertion',{'a'=>A}).each{|e| puts "assertion ID=#{e['ID']} NameID=#{e.at_xpath('.//a:NameID',{'a'=>A})&.text}"}
  puts "all //*[@ID] ids: "+nd.xpath('//*[@ID]').map{|e| e['ID']}.inspect
rescue=>e; puts "Nokogiri ERR #{e.class}: #{e.message}"; end
