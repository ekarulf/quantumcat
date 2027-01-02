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

function environment(t) {
  const dir=resolve('dist');
  // Start with the original schema and advance a local clock. No test hooks
  // or time overrides are present in the deployed Worker.
  const fixture=`
    import { Directory } from './worker.js';
    export { default } from './worker.js';
    const realNow=Date.now;
    let now;
    Date.now=()=>now ?? realNow();
    export class TestDirectory extends Directory {
      constructor(ctx,env) {
        ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS peers (id TEXT PRIMARY KEY, nonce TEXT NOT NULL, expires INTEGER NOT NULL, body TEXT)');
        super(ctx,env);
      }
      async fetch(req) {
        now ??= realNow();
        now+=Number(req.headers.get('X-Test-Advance')||0);
        if (req.headers.has('X-Test-Count')) {
          return Response.json(this.ctx.getWebSockets().filter(ws=>ws.readyState===WebSocket.OPEN).length);
        }
        if (req.headers.has('X-Test-Alarm')) {
          const deadline=await this.ctx.storage.getAlarm();
          await this.alarm();
          return Response.json({until:deadline-now});
        }
        if (!req.headers.has('X-Test-Expire')) return super.fetch(req);
        const id='qpeer:'+new URL(req.url).pathname.slice(6);
        const expiry=this.sql.exec('SELECT expires FROM peers WHERE id=?',id).one().expires;
        const scheduled=await this.ctx.storage.getAlarm();
        now=expiry;
        const status=(await super.fetch(req)).status;
          await this.alarm();
        const remaining=this.sql.exec('SELECT count(*) AS n FROM peers').one().n;
        return Response.json({alarmDelta:scheduled-expiry,status,remaining});
      }
    }`;
  const mf=new Miniflare(convertV4MiniflareOptions({
    modulesRoot:dir,modules:[
      {type:'ESModule',path:resolve(dir,'fixture.js'),contents:fixture},
      {type:'ESModule',path:resolve(dir,'worker.js')}
    ],
    compatibilityDate:cfg.compatibility_date,bindings:cfg.vars,
    durableObjects:{DIRECTORY:{className:'TestDirectory',useSQLite:true}},
    ratelimits:Object.fromEntries(cfg.ratelimits.map(({name,...rule})=>[name,rule]))
  }));
  t.after(()=>mf.dispose());
  const send=(method,data,path=link)=>mf.dispatchFetch(path,{method,headers:{'Content-Type':'application/json'},body:data,redirect:'manual'});
  const head=async(advance=0)=>{
    const r=await mf.dispatchFetch(link,{method:'HEAD',headers:{'X-Test-Advance':String(advance)}});
    assert.equal(r.status,204);
    return [+r.headers.get('Qcat-Issued'),r.headers.get('Qcat-Nonce')];
  };
  return {mf,head,send};
}

test('Worker enforces one-time challenges, refresh limits, expiry and signed withdrawal',async t=>{
  const {mf,head,send}=environment(t);
  await t.test('only root reads redirect to the homepage, without forwarding query parameters',async()=>{
    for (const method of ['GET','HEAD']) {
      for (const path of ['/','/?next=https://example.org/']) {
        const response=await send(method,undefined,origin+path);
        assert.equal(response.status,302);
        assert.equal(response.headers.get('Location'),'https://qcat.dev/');
      }
    }
    assert.equal((await send('POST',undefined,origin+'/')).status,404);
    assert.equal((await send('GET',undefined,origin+'/peer/')).status,404);
    assert.equal((await send('GET',undefined,'https://discover.example.org/')).status,404);
  });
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
  const initial=status[0]===204?first:other;
  assert.equal(await live.text(),initial);
  const early=await head();
  const wrongSigner=body(...early,{},ml_dsa87.keygen().secretKey);
  assert.equal((await send('PUT',wrongSigner)).status,403);
  const blocked=await send('PUT',body(...early));
  assert.equal(blocked.status,429);
  assert.equal(blocked.headers.get('Retry-After'),'1800');
  assert.equal(await blocked.text(),initial);
  const routeChange=body(...await head(30*minute-1),{network:'tailcat',region:301});
  const stillBlocked=await send('PUT',routeChange);
  assert.equal(stillBlocked.status,429);
  assert.equal(stillBlocked.headers.get('Retry-After'),'1');
  assert.equal(await (await send('GET')).text(),initial);
  const [stamp,challenge2]=await head(1);
  // An early challenge cannot become an eligible refresh by waiting.
  assert.equal((await send('PUT',routeChange)).status,429);
  const updated=body(stamp,challenge2,{network:'tailcat',region:301});
  assert.equal((await send('PUT',updated)).status,204);
  assert.equal(await (await send('GET')).text(),updated);
  assert.equal((await send('PUT',updated)).status,409);
  assert.equal((await send('DELETE',updated)).status,400);
  assert.equal((await send('DELETE',body(...await head(),{method:'DELETE',expires:0}))).status,400);
  const withdraw=async()=>{
    const [now,proof]=await head();
    const withdrawal=body(now,proof,{method:'DELETE',expires:now});
    assert.equal((await send('DELETE',withdrawal)).status,204);
    assert.equal((await send('GET')).status,404);
  };
  await withdraw();
  assert.equal((await send('PUT',first)).status,400); // Challenge expired.
  assert.equal((await send('PUT',updated)).status,409); // Still fresh but consumed.
  // Permit a single immediate restart, without permitting repeated churn.
  assert.equal((await send('PUT',body(...await head()))).status,204);
  await withdraw();
  const churn=await send('PUT',body(...await head()));
  assert.equal(churn.status,429);
  assert.equal(churn.headers.get('Retry-After'),'1800');
  assert.equal(await churn.text(),'');
  assert.equal((await send('GET')).status,404);
  assert.equal((await send('PUT',body(...await head(30*minute)))).status,204);
  assert.equal((await send('PUT',body(...await head(60*minute)))).status,204);
  assert.equal((await mf.dispatchFetch(link,{headers:{Accept:'text/html'}})).status,200);
  const expired=await mf.dispatchFetch(link,{headers:{'X-Test-Expire':'yes'}});
  assert.deepEqual(await expired.json(),{alarmDelta:0,status:404,remaining:0});
  assert.equal((await send('GET')).status,404);
});

const makeChannel=()=>Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
const clientHeaders=channel=>({
  Upgrade:'websocket','Qcat-Pair-Role':'client','Qcat-Pair-Channel':channel
});
function ownerHeaders(channel,issued,key=keys.secretKey) {
  const data=Buffer.from(JSON.stringify([origin,id,channel,issued]));
  return {
    ...clientHeaders(channel),'Qcat-Pair-Role':'server','Qcat-Pair-Issued':String(issued),
    'Qcat-Pair-Signature':b64(ml_dsa87.sign(data,key,{context:Buffer.from('qcat-pair-open-v1')}))
  };
}

function pairing(t) {
  const {mf,head,send}=environment(t);
  const upgrade=headers=>mf.dispatchFetch(link+'/pair',{headers,redirect:'manual'});
  async function connect(headers) {
    const res=await upgrade(headers);
    assert.equal(res.status,101);
    const ws=res.webSocket;
    const received=[];
    const closed=new Promise(resolve=>ws.addEventListener('close',event=>{
      if (ws.readyState===2) ws.close();
      resolve(event);
    }));
    ws.addEventListener('message',event=>received.push(event.data));
    ws.accept();
    return {ws,received,closed};
  }
  async function open() {
    const channel=makeChannel();
    const [now]=await head(1);
    const server=await connect(ownerHeaders(channel,now));
    const client=await connect(clientHeaders(channel));
    return {server,client,channel};
  }
  // When neither side exchanged a data frame, Miniflare's Node adapter
  // delays its close event. Check both sockets at the Worker instead.
  async function closed() {
    for (let i=0;i<30;i++) {
      const res=await mf.dispatchFetch(link,{headers:{'X-Test-Count':'yes'}});
      if (await res.json()===0) return;
      await new Promise(resolve=>setTimeout(resolve,10));
    }
    assert.fail('socket still open');
  }
  return {mf,head,send,upgrade,connect,open,closed};
}

test('only the owner of a live record can invite one client for a single exchange',{timeout:8000},async t=>{
  const {mf,head,send,upgrade,connect}=pairing(t);
  const channel=makeChannel();
  const [issued,proof]=await head();
  const owner=ownerHeaders(channel,issued);
  const client=clientHeaders(channel);
  assert.equal((await upgrade(owner)).status,404);
  assert.equal((await send('PUT',body(issued,proof))).status,204);
  assert.equal((await send('GET',undefined,link+'/pair')).status,400);
  assert.equal((await send('DELETE',undefined,link+'/pair')).status,400);
  assert.equal((await mf.dispatchFetch(link+'/pair?a',{headers:owner})).status,404);
  assert.equal((await upgrade({...owner,Origin:'https://example.org'})).status,400);
  assert.equal((await upgrade({...owner,'Qcat-Pair-Role':'client'})).status,400);
  assert.equal((await upgrade({...owner,'Qcat-Pair-Channel':channel.slice(0,-1)+'B'})).status,400);
  assert.equal((await upgrade({...owner,'Qcat-Pair-Channel':makeChannel()})).status,403);
  assert.equal((await upgrade(ownerHeaders(channel,issued,ml_dsa87.keygen().secretKey))).status,403);
  assert.equal((await upgrade(ownerHeaders(channel,issued-30001))).status,409);
  assert.equal((await upgrade(ownerHeaders(channel,issued+30001))).status,409);
  assert.equal((await upgrade(client)).status,404);
  const a=await connect(owner);
  assert.equal((await upgrade(ownerHeaders(makeChannel(),issued+1,ml_dsa87.keygen().secretKey))).status,403);
  assert.equal((await upgrade(ownerHeaders(makeChannel(),issued+1))).status,409);
  assert.equal((await upgrade(clientHeaders(makeChannel()))).status,404);
  const b=await connect(client);
  assert.equal((await upgrade(client)).status,404);
  const request=crypto.getRandomValues(new Uint8Array(12288));
  const response=crypto.getRandomValues(new Uint8Array(100));
  a.ws.addEventListener('message',()=>a.ws.send(response));
  b.ws.send(request);
  await Promise.all([a.closed,b.closed]);
  assert.deepEqual(a.received,[request.buffer]);
  assert.deepEqual(b.received,[response.buffer]);
  assert.equal((await upgrade(client)).status,404);
  assert.equal((await upgrade(owner)).status,409);
  assert.equal((await send('GET')).status,200);
});

test('the owner can wait for a second client frame before replying',{timeout:8000},async t=>{
  const {send,head,open}=pairing(t);
  assert.equal((await send('PUT',body(...await head()))).status,204);
  const {server,client}=await open();
  const request=new Uint8Array([1]), confirmation=new Uint8Array(12288), decision=new Uint8Array([3]);
  server.ws.addEventListener('message',()=>{
    if (server.received.length===2) server.ws.send(decision);
  });
  client.ws.send(request);
  client.ws.send(confirmation);
  await Promise.all([server.closed,client.closed]);
  assert.deepEqual(server.received,[request.buffer,confirmation.buffer]);
  assert.deepEqual(client.received,[decision.buffer]);
});

test('pairing closes both ends on cancellation or invalid frame order and size',{timeout:8000},async t=>{
  const {send,head,open,upgrade,closed}=pairing(t);
  assert.equal((await send('PUT',body(...await head()))).status,204);
  for (const cancel of ['client','server']) {
    const pair=await open();
    pair[cancel].ws.close(4001,'local private reason');
    await closed();
    assert.equal((await upgrade(clientHeaders(pair.channel))).status,404);
  }
  for (const bad of ['text',new Uint8Array(0),new Uint8Array(12289)]) {
    const {server,client}=await open();
    client.ws.send(bad);
    await closed();
    assert.equal(server.received.length,0);
  }
  {
    const {server,client}=await open();
    server.ws.send(new Uint8Array([42]));
    await closed();
    assert.equal(client.received.length,0);
  }
  {
    const {server,client}=await open();
    client.ws.send(new Uint8Array([1]));
    client.ws.send(new Uint8Array([2]));
    client.ws.send(new Uint8Array([3]));
    await closed();
    assert.deepEqual(server.received,[new Uint8Array([1]).buffer,new Uint8Array([2]).buffer]);
  }
});

test('pairing respects the two-minute alarm, registration deadline and withdrawal',{timeout:8000},async t=>{
  const {mf,head,send,upgrade,open,connect,closed}=pairing(t);
  const alarm=async advance=>{
    const res=await mf.dispatchFetch(link,{headers:{'X-Test-Advance':String(advance),'X-Test-Alarm':'yes'}});
    return (await res.json()).until;
  };
  const [first,proof]=await head();
  assert.equal((await send('PUT',body(first,proof))).status,204);
  {
    const {channel}=await open();
    assert.equal(await alarm(2*minute-1),1);
    assert.equal(await alarm(1),0);
    await closed();
    assert.equal((await upgrade(clientHeaders(channel))).status,404);
    assert.equal(await alarm(0),lease-2*minute-1);
  }
  {
    const {server,client}=await open();
    // Expiry is enforced even when the scheduler is late.
    await head(2*minute);
    client.ws.send(new Uint8Array([1]));
    await closed();
    assert.equal(server.received.length,0);
  }
  {
    const {channel}=await open();
    const [now,nonce]=await head();
    assert.equal((await send('DELETE',body(now,nonce,{method:'DELETE',expires:now}))).status,204);
    await closed();
    assert.equal((await upgrade(clientHeaders(channel))).status,404);
    assert.equal((await send('PUT',body(...await head()))).status,204);
    assert.equal((await upgrade(ownerHeaders(channel,now))).status,409);
  }
  {
    const [now]=await head(lease-1000);
    const channel=makeChannel();
    await connect(ownerHeaders(channel,now));
    assert.equal(await alarm(1000),0);
    await closed();
    assert.equal((await send('GET')).status,404);
  }
});
