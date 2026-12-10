// The password check runs on the device: the password (and its full hash) never appear in any request.
const assert=require('node:assert/strict'),{webcrypto}=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
global.document={createElement:()=>({}),getElementById:()=>null};
const zxcvbn=require('../static/vendor/zxcvbn-4.4.2.js');
const W=require('../static/password_workspace.js');
const words=JSON.parse(fs.readFileSync(path.join(__dirname,'../static/password_words.json'),'utf8'));
let checks=0;const ok=async fn=>{await fn();checks++;};
const sha1=t=>require('node:crypto').createHash('sha1').update(t).digest('hex').toUpperCase();
(async()=>{
 await ok(async()=>assert.equal(await W.sha1Hex('password',webcrypto.subtle),'5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8'));
 // Leak check: only the 5-character prefix goes out, straight to HIBP, with padding and no cookies.
 for(const [password,reply,status,count] of [['Summer2024!',null,'found',52341],['violet-anchor-quartz-meadow-71',null,'not_found',undefined]]){
  await ok(async()=>{const hash=sha1(password),seen=[];
   const fetchFn=async(url,init)=>{seen.push({url,init});const lines=['0018A45C4D1DEF81644B54AB7F969B88D65:3',hash.slice(5)+':'+(status==='found'?count:0),'00D4F6E8FA6EECAD2A3AA415EEC418D38EC:2'];return {ok:true,text:async()=>lines.join('\r\n')};};
   const r=await W.breach(password,fetchFn,webcrypto.subtle);
   assert.deepEqual(r,status==='found'?{status,count}:{status});
   assert.equal(seen.length,1);assert.equal(seen[0].url,'https://api.pwnedpasswords.com/range/'+hash.slice(0,5));
   assert.equal(seen[0].init.headers['Add-Padding'],'true');assert.equal(seen[0].init.credentials,'omit');assert.equal(seen[0].init.referrerPolicy,'no-referrer');
   assert(!JSON.stringify(seen).includes(password));assert(!JSON.stringify(seen).includes(hash.slice(5)));});
 }
 await ok(async()=>assert.deepEqual(await W.breach('x',async()=>{throw Error('offline');},webcrypto.subtle),{status:'unavailable'}));
 await ok(async()=>assert.deepEqual(await W.breach('x',async()=>({ok:false,status:429}),webcrypto.subtle),{status:'unavailable'}));
 // What MyScanner receives: results only.
 await ok(async()=>{const password='Galatasaray1905!',sent=[];
  const fetchFn=async(url,init)=>{sent.push(url+JSON.stringify(init||{}));return {ok:true,text:async()=>''};};
  const body=await W.measure(password,{check:true,turkish:words.turkish,hints:['ahmet88'],zx:zxcvbn,fetchFn,subtle:webcrypto.subtle});
  assert.deepEqual(Object.keys(body).sort(),['guesses_log10','length','patterns','pwned','rank']);
  assert.equal(body.length,16);assert(body.patterns.includes('turkish'));assert(body.rank<3);
  const wire=JSON.stringify(body)+sent.join('');assert(!wire.includes(password));assert(!wire.toLowerCase().includes('galatasaray'));assert(!wire.includes(sha1(password)));});
 await ok(async()=>{const body=await W.measure('ahmet88sifre',{check:false,turkish:words.turkish,hints:['ahmet88'],zx:zxcvbn});
  assert.deepEqual(body.pwned,{status:'skipped'});assert(body.patterns.includes('personal'));});
 await ok(async()=>{const body=await W.measure('x',{check:false,zx:undefined});assert.equal(body.rank,null);});
 // Generators: device randomness only; passphrases are long and not on the Turkish detection list.
 await ok(async()=>{const seen=new Set();for(let i=0;i<200;i++){const p=W.passphrase(words.passphrase,webcrypto);const parts=p.split('-');assert.equal(parts.length,7);assert(/^\d\d$/.test(parts[6]));
   assert.equal(parts.slice(0,6).filter(w=>/^[A-Z]/.test(w)).length,1);seen.add(p);
   assert(zxcvbn(p,words.turkish).score>=3,p);}assert.equal(seen.size,200);});
 await ok(async()=>{assert(words.passphrase.length>=250);assert(words.passphrase.every(w=>!words.turkish.includes(w)));assert.throws(()=>W.passphrase(['a'],webcrypto),/word list/);});
 // The page never posts the password: its only endpoint is the results-only summary.
 await ok(async()=>{const js=fs.readFileSync(path.join(__dirname,'../static/password_workspace.js'),'utf8');
  assert(!js.includes('/api/check-password'));assert(js.includes("'/api/password-summary'"));assert(!js.includes('AIAssistant'));});
 console.log(`PASS: ${checks} on-device password check assertions (no password or full hash leaves the device)`);
})().catch(e=>{console.error(e);process.exit(1);});
