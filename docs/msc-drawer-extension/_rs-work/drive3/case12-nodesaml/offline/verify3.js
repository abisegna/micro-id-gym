const fs=require('fs');
const base=process.argv[2];
const xc=require(base+'/node_modules/xml-crypto/package.json').version;
const nsv=require(base+'/node_modules/@node-saml/node-saml/package.json').version;
const {SAML}=require(base+'/node_modules/@node-saml/node-saml');
console.log('  [node-saml '+nsv+' + xml-crypto '+xc+']');
const cert=fs.readFileSync('/work/TEST_CERT.b64','utf8');
// tests.spec vectors (OneLogin TEST_CERT, audience:false)
const onelogin=[['conforming.xml','conf'],['attack.xml','extra-unsigned'],['attack_nested.xml','nested-dsObject']];
const cfgOL={callbackUrl:'http://localhost/saml/consume',entryPoint:'x',idpCert:cert,audience:false,issuer:'onesaml_login',wantAuthnResponseSigned:false,validateInResponseTo:'never',acceptedClockSkewMs:10**12};
// static signatures vectors (static/cert.pem)
const idpCert=fs.readFileSync('/work/nodesaml-repo/test/static/cert.pem','ascii');
const SIG='/work/nodesaml-repo/test/static/signatures';
const statics=[
 ['invalid/response.root-resigned-by-attacker-assertion-unsigned-attackers-cert-at-keyinfo.xml',{wantAssertionsSigned:false}],
 ['valid/response.root-signed.assertion-unsigned.xml',{wantAssertionsSigned:false}],
];
(async()=>{
 for(const [f,lbl] of onelogin){
  const b64=Buffer.from(fs.readFileSync('/work/'+f,'utf8')).toString('base64');
  try{const {profile}=await new SAML(cfgOL).validatePostResponseAsync({SAMLResponse:b64});console.log('   '+lbl+': ACCEPT nameID='+(profile&&profile.nameID));}
  catch(e){console.log('   '+lbl+': REJECT ['+e.message+']');}
 }
 for(const [f,opt] of statics){
  const cfg=Object.assign({callbackUrl:'http://localhost/saml/consume',idpCert,issuer:'onesaml_login',audience:false,validateInResponseTo:'never',acceptedClockSkewMs:10**12},opt);
  try{const {profile}=await new SAML(cfg).validatePostResponseAsync({SAMLResponse:fs.readFileSync(SIG+'/'+f,'base64')});console.log('   '+f.split('/')[1].slice(0,40)+': ACCEPT nameID='+(profile&&profile.nameID));}
  catch(e){console.log('   '+f.split('/')[1].slice(0,40)+': REJECT ['+e.message+']');}
 }
})();
