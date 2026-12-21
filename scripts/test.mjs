import assert from 'node:assert/strict';
import {webcrypto,randomBytes,createHash,generateKeyPairSync} from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
globalThis.crypto||=webcrypto;
const {default:worker}=await import('../worker/index.js');
let privateRepo=true,requests=0;
const records=new Map();
const admin=randomBytes(32).toString('hex');
const env={GITHUB_REPOSITORY:'test/private',GITHUB_TOKEN:'mock-token',OWNER_ACCESS_KEY_HASH:createHash('sha256').update(admin).digest('hex'),
 VAPID_JWK:JSON.stringify(generateKeyPairSync('ec',{namedCurve:'prime256v1'}).privateKey.export({format:'jwk'})),
 API_LIMIT:{async limit(){return {success:true}}},ASSETS:{async fetch(req){const p=new URL(req.url).pathname;try{return new Response(await fs.readFile(path.join(new URL('../public/',import.meta.url).pathname,p)),{headers:{'Content-Type':p.endsWith('.png')?'image/png':'image/jpeg'}})}catch{return new Response('Not found',{status:404})}}}};
const response=(body,status=200)=>new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json'}});
globalThis.fetch=async(url,opts={})=>{
 requests++;const u=new URL(url);assert.equal(u.origin,'https://api.github.com');assert.equal(opts.headers.Authorization,'Bearer mock-token');
 if(u.pathname==='/repos/test/private')return response({private:privateRepo});
 const k=u.pathname.split('/contents/')[1],r=records.get(k);
 if(opts.method==='PUT'){
  const body=JSON.parse(opts.body);if(r&&body.sha!==r.sha)return response({},409);
  if(!r&&body.sha)return response({},409);
  const bytes=Buffer.from(body.content,'base64'),sha=createHash('sha1').update(bytes).digest('hex');records.set(k,{bytes,sha});return response({content:{sha}},201);
 }
 if(!r)return response({},404);
 if(opts.headers.Accept==='application/vnd.github.raw+json')return new Response(r.bytes);
 return response({sha:r.sha,size:r.bytes.length,encoding:'base64',content:r.bytes.toString('base64')});
};
async function api(action,key,extra={},override=env){
 const req=new Request('https://aegis.example/api',{method:action?'POST':'GET',headers:{'Content-Type':'application/json',...(key?{Authorization:'Bearer '+key}:{}),...extra},...(action?{body:JSON.stringify(action)}:{})});
 const r=await worker.fetch(req,override);return {status:r.status,data:await r.json()};
}
assert.equal((await api(null,null,{'oai-authenticated-user-id':'forged','oai-authenticated-user-email':'forged@example.com'})).status,401);
assert.equal(requests,0,'no GitHub calls on anonymous visits');
assert.equal((await api({action:'session.login'},randomBytes(32).toString('hex'))).status,401);
assert.equal((await api({action:'session.login'},admin,{},{})).status,503);
let r=await api({action:'session.login'},admin);
assert.equal(r.status,200,JSON.stringify(r.data));assert.equal(r.data.me.role,'admin');const owner=r.data.sessionToken;
assert.equal(r.data.badgeCatalog.length,72);
assert.equal((await api(null,owner)).status,200);
assert.equal((await api(null,admin)).status,401,'master not session');
r=await api({action:'member.add',name:'Tester',rights:['accounts.view','accounts.submit','accounts.rate','chat','forums.done']},owner);
assert.equal(r.status,200);const memberKey=r.data.generated;
r=await api({action:'session.login'},memberKey);assert.equal(r.status,200);const member=r.data.sessionToken;
assert.equal(r.data.me.role,'member');assert.equal((await api({action:'member.add',name:'Unauthorized'},member)).status,400);
assert.equal((await api({action:'profile.badge.self',badge:'atlas',grant:true},member)).status,400);
const file=await fs.readFile(new URL('../public/badges/first.png',import.meta.url));
r=await api({action:'account.save',name:'Test entry',images:['data:image/png;base64,'+file.toString('base64')]},owner);
assert.equal(r.status,200,JSON.stringify(r.data));const image=r.data.accounts[0].images[0];assert(image.startsWith('/media/'));
assert(records.has('registry.json'));assert([...records.keys()].some(k=>k.startsWith('media/')));
assert(!records.get('registry.json').bytes.toString().includes(file.toString('base64')));
assert(!records.get('registry.json').bytes.toString().includes(admin));
assert(!records.get('registry.json').bytes.toString().includes('mock-token'));
let resp=await worker.fetch(new Request('https://aegis.example'+image),env);assert.equal(resp.status,200);assert.deepEqual(Buffer.from(await resp.arrayBuffer()),file);
resp=await worker.fetch(new Request('https://aegis.example'+image.split('?')[0]),env);assert.equal(resp.status,404);
resp=await worker.fetch(new Request('https://aegis.example/api/reminders',{method:'POST',headers:{'X-Aegis-Scheduled':'1'}}),env);assert.equal(resp.status,404);
assert.equal(typeof worker.scheduled,'function');
privateRepo=false;assert.equal((await api(null,owner)).status,400);privateRepo=true;
r=await api(null,owner);assert.equal(r.status,200);
for(const b of r.data.badgeCatalog){const resp=await worker.fetch(new Request('https://aegis.example/badges/'+b.id+'.png'),env);assert.equal(resp.status,200,b.id);}
for(let i=1;i<=24;i++){const resp=await worker.fetch(new Request('https://aegis.example/guide/'+String(i).padStart(2,'0')+'.jpg'),env);assert.equal(resp.status,200);}
assert.equal((await worker.fetch(new Request('https://aegis.example/'),env)).status,200);
console.log('PASS: owner bootstrap, spoofed identity refused, no anonymous storage calls, member permissions, signed private images, public database rejected, closed reminder route, 72 badges, 24 guides.');
