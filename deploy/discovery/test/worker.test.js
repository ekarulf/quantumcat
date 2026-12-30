import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { challenge, peerID, verify, context, lease, minute } from '../src/protocol.js';

const cfg=JSON.parse(readFileSync('wrangler.json'));
const origin=cfg.vars.ORIGIN;
const b64=b=>Buffer.from(b).toString('base64');
const keys=ml_dsa87.keygen();
const id=peerID(keys.publicKey);
const link=origin+'/peer/'+id.slice(6);
const makeKey=()=>b64(x25519.keygen().publicKey);
const node=makeKey(), disco=makeKey();
function body(issued,nonce,overrides={},signer=keys.secretKey) {
  const record={v:1,origin,method:'PUT',id,publicKey:b64(keys.publicKey),node,disco,
    network:'qcat',region:903,issued,expires:issued+lease,nonce,...overrides};
  const signature=b64(ml_dsa87.sign(Buffer.from(JSON.stringify(record)),signer,{context}));
  return JSON.stringify({record,signature});
}

test('validate key digest, canonical envelope, issuer, scope, expiry and transport',()=>{
  const secret=crypto.getRandomValues(new Uint8Array(32));
  const issued=Date.now(), nonce=challenge(secret,origin,id,issued,'');
  const check=(raw,now=issued)=>verify(raw,cfg.vars,id,'PUT',now,secret,'');
  const signed=body(issued,nonce);
  const record=check(signed);
  assert.equal(record.id,id);
  assert.equal(record.expires-issued,30*24*60*60*1000);
  assert.equal(check(signed,issued+minute),400);
  assert.equal(check(signed,issued-1),400);
  assert.equal(check(signed.replace('"v":1','"v":1,"v":1')),400);
  assert.equal(check(signed.replace('"v":1','"v":1,"name":"private"')),400);
  assert.equal(check(signed.replace('"region":903','"region":904')),403);
  assert.equal(check(body(issued,nonce,{},ml_dsa87.keygen().secretKey)),403);
  for(const change of [{origin:'https://other.example.org'},{method:'DELETE'},{expires:issued+lease+1},
      {publicKey:b64(ml_dsa87.keygen().publicKey)},{region:0},{network:'private'},{region:304},
      {network:'tailcat',region:903},{node:disco},{disco:b64(new Uint8Array(32))},
      {node:b64(new Uint8Array(32).fill(255))},{node:'broken'},{nonce:makeKey()}]) {
    assert.equal(typeof check(body(issued,nonce,change)),'number');
  }
});

test('only an independent origin can enable a private map',()=>{
  const secret=crypto.getRandomValues(new Uint8Array(32));
  const issued=Date.now();
  function submit(domain) {
    const env={ORIGIN:domain,REGIONS:{private:[101]}};
    const nonce=challenge(secret,domain,id,issued,'');
    const raw=body(issued,nonce,{origin:domain,network:'private',region:101});
    return verify(raw,env,id,'PUT',issued,secret,'');
  }
  assert.equal(submit('https://discover.qcat.dev'),422);
  assert.equal(submit('https://discover.example.org').id,id);
});

test('Worker and SQLite enforce one-time challenges, expiry, and signed withdrawal',async t=>{
  const dir=resolve('dist');
  // Exercise the real lookup and alarm on the expiry boundary, without a
  // 30-day delay or a test endpoint in the deployed Worker.
  const fixture=`
    import { Directory } from './worker.js';
    export { default } from './worker.js';
    export class TestDirectory extends Directory {
      async fetch(req) {
        if (!req.headers.has('X-Test-Expire')) return super.fetch(req);
        const id='qpeer:'+new URL(req.url).pathname.slice(6);
        const expiry=this.sql.exec('SELECT expires FROM peers WHERE id=?',id).one().expires;
        const scheduled=await this.ctx.storage.getAlarm();
        this.sql.exec('UPDATE peers SET expires=? WHERE id=?',Date.now(),id);
        const status=(await super.fetch(req)).status;
        await this.alarm();
        const remaining=this.sql.exec('SELECT count(*) AS n FROM peers').one().n;
        return Response.json({scheduled:scheduled===expiry,status,remaining});
      }
    }`;
  const mf=new Miniflare(convertV4MiniflareOptions({
    modulesRoot:dir,modules:[
      {type:'ESModule',path:resolve(dir,'fixture.js'),contents:fixture},
      {type:'ESModule',path:resolve(dir,'worker.js')}
    ],
    compatibilityDate:'2026-09-15',bindings:cfg.vars,
    durableObjects:{DIRECTORY:{className:'TestDirectory',useSQLite:true}},
    ratelimits:Object.fromEntries(cfg.ratelimits.map(({name,...rule})=>[name,rule]))
  }));
  t.after(()=>mf.dispose());
  const send=(method,data,path=link)=>mf.dispatchFetch(path,{method,headers:{'Content-Type':'application/json'},body:data,redirect:'manual'});
  const head=async()=>{
    const r=await send('HEAD');
    assert.equal(r.status,204);
    return [+r.headers.get('Qcat-Issued'),r.headers.get('Qcat-Nonce')];
  };
  assert.equal((await send('GET')).status,404);
  assert.equal((await send('GET',undefined,link+'?x')).status,404);
  assert.equal((await send('GET',undefined,link.slice(0,-1)+'B')).status,404);
  assert.equal((await send('POST')).status,405);
  assert.equal((await send('PUT','x'.repeat(13*1024))).status,413);
  const first=body(...await head()), other=body(...await head());
  const status=await Promise.all([first,other].map(async b=>(await send('PUT',b)).status));
  assert.deepEqual([...status].sort(),[204,409]);
  const live=await send('GET');
  assert.equal(live.status,200);
  assert.match(live.headers.get('Cache-Control'),/no-store/);
  assert.equal(await live.text(),status[0]===204?first:other);
  const [stamp,challenge2]=await head();
  const updated=body(stamp,challenge2,{network:'tailcat',region:301});
  assert.equal((await send('PUT',updated)).status,204);
  assert.equal(await (await send('GET')).text(),updated);
  assert.equal((await send('PUT',updated)).status,409);
  assert.equal((await send('DELETE',updated)).status,400);
  assert.equal((await send('DELETE',body(...await head(),{method:'DELETE',expires:0}))).status,400);
  const [now,proof]=await head();
  const withdrawal=body(now,proof,{method:'DELETE',expires:now});
  assert.equal((await send('DELETE',withdrawal)).status,204);
  assert.equal((await send('GET')).status,404);
  assert.equal((await send('PUT',first)).status,409);
  assert.equal((await send('PUT',body(...await head()))).status,204);
  assert.equal((await mf.dispatchFetch(link,{headers:{Accept:'text/html'}})).status,200);
  const expired=await mf.dispatchFetch(link,{headers:{'X-Test-Expire':'yes'}});
  assert.deepEqual(await expired.json(),{scheduled:true,status:404,remaining:0});
  assert.equal((await send('GET')).status,404);
});
