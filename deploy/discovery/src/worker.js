import { DurableObject } from 'cloudflare:workers';
import { minute, maxBody, verify, challenge } from './protocol.js';

const baseHeaders = {
  'Cache-Control':'private, no-store, no-transform',
  'Referrer-Policy':'no-referrer',
  'X-Content-Type-Options':'nosniff',
  'X-Robots-Tag':'noindex, nofollow, noarchive',
  'Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
};
function reply(status, body=null, headers={}) {
  return new Response(body,{status,headers:{...baseHeaders,...headers}});
}
function page(link,active) {
  const heading = active ? 'Pair with this server' : 'This server isn’t listed';
  const steps = active ? `<p>Scan the QR code in QuantumCat or paste the link below. Confirm the full peer ID with the operator before saving.</p><code>${link}</code>
  <h2>From a terminal</h2><code>qcat peer add server ${link}</code>
  <p>Choose a local name in place of <b>server</b>. The server operator must also approve your client identity. If you run a server from this same configuration, adding the peer authorizes it to use your published services.</p>`
  : '<p>The registration may have expired. Ask the operator to run <code>qcat serve</code> with <code>--qr</code> and the usual service options.</p>';
  return reply(active?200:404,`<!doctype html><html lang="en"><meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1"><title>${heading} · QuantumCat</title>
  <style>body{margin:10vh auto;max-width:37rem;padding:0 1.5rem;font:17px/1.55 system-ui;color:#14304b;background:#f6faf9}h1{font-size:2rem;line-height:1.2}h2{font-size:1.1rem;margin-top:2rem}header{color:#086558;font-weight:650}code{font-size:.9rem;overflow-wrap:anywhere}main>code{display:block;user-select:all;padding:1rem;background:#e6efee;border-radius:8px}</style>
  <header>QuantumCat</header><main><h1>${heading}</h1>${steps}</main></html>`,{'Content-Type':'text/html; charset=utf-8'});
}

async function read(req) {
  if (!req.body || Number(req.headers.get('Content-Length'))>maxBody) return null;
  const reader=req.body.getReader();
  const bytes=new Uint8Array(maxBody);
  let pos=0;
  for (;;) {
    const {value,done}=await reader.read();
    if (done) break;
    if (pos+value.length>maxBody) { await reader.cancel(); return null; }
    bytes.set(value,pos);
    pos+=value.length;
  }
  try { return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes.subarray(0,pos)); }
  catch { return null; }
}

export default {
  async fetch(req,env) {
    try {
      const url=new URL(req.url);
      if (env.ORIGIN!=='https://discover.qcat.dev' && env.PRIVATE_MAP &&
          req.url===env.ORIGIN+'/derpmap.json' && req.method==='GET') {
        return reply(200,JSON.stringify(env.PRIVATE_MAP),{'Content-Type':'application/json'});
      }
      const id=url.pathname.match(/^\/peer\/([A-Z2-7]{51}[AQ])$/)?.[1];
      if (!id || req.url!==env.ORIGIN+'/peer/'+id || url.protocol!=='https:') return reply(404);
      const write=req.method==='PUT'||req.method==='DELETE';
      if (!write && !['GET','HEAD'].includes(req.method)) return reply(405);
      if (write && req.headers.get('Content-Type')!=='application/json') return reply(415);
      const limit=write?env.WRITES:env.READS;
      if (!(await limit.limit({key:req.headers.get('CF-Connecting-IP')||'unknown'})).success)
        return reply(429,null,{'Retry-After':'60'});
      // Bound the number of objects even when callers invent random IDs.
      return await env.DIRECTORY.get(env.DIRECTORY.idFromName('v1/'+id[0])).fetch(req);
    } catch {return reply(503);}
  }
};

export class Directory extends DurableObject {
  constructor(ctx,env) {
    super(ctx,env);
    this.sql=ctx.storage.sql;
    this.sql.exec('CREATE TABLE IF NOT EXISTS peers (id TEXT PRIMARY KEY, nonce TEXT NOT NULL, expires INTEGER NOT NULL, body TEXT)');
    this.sql.exec('CREATE INDEX IF NOT EXISTS expiry ON peers(expires)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY, secret BLOB NOT NULL)');
    const seed=crypto.getRandomValues(new Uint8Array(32));
    this.sql.exec('INSERT OR IGNORE INTO settings VALUES (1,?)',seed);
    this.secret=new Uint8Array(this.sql.exec('SELECT secret FROM settings WHERE id=1').one().secret);
  }
  async schedule() {
    const deadline=this.sql.exec('SELECT min(expires) AS deadline FROM peers').one().deadline;
    if (deadline!==null) await this.ctx.storage.setAlarm(deadline);
  }
  async alarm() {
    this.sql.exec('DELETE FROM peers WHERE expires <= ?',Date.now());
    await this.schedule();
  }
  async fetch(req) {
    const id='qpeer:'+new URL(req.url).pathname.slice(6);
    const write=req.method==='PUT'||req.method==='DELETE';
    const raw=write?await read(req):null;
    if (write && raw===null) return reply(413);
    // No await between reading the generation, verifying the proof and
    // consuming the challenge. Concurrent refreshes cannot both win.
    const now=Date.now();
    const row=this.sql.exec('SELECT nonce,body FROM peers WHERE id=? AND expires>?',id,now).toArray()[0];
    const previous=row?.nonce||'';
    if (req.method==='HEAD') {
      return reply(204,null,{'Qcat-Nonce':challenge(this.secret,this.env.ORIGIN,id,now,previous),
        'Qcat-Issued':String(now),'Qcat-Current':previous});
    }
    if (req.method==='GET') {
      if (req.headers.get('Accept')?.includes('text/html')) return page(req.url,!!row?.body);
      return row?.body?reply(200,row.body,{'Content-Type':'application/json'}):reply(404);
    }
    const r=verify(raw,this.env,id,req.method,now,this.secret,previous);
    if (typeof r==='number') return reply(r);
    const remove=req.method==='DELETE';
    if (remove && !row?.body) return reply(404);
    if (!row && this.sql.exec('SELECT count(*) AS n FROM peers WHERE expires>?',now).one().n>=256)
      return reply(429);
    // Keep a withdrawal marker through the validity of all older challenges.
    this.sql.exec('INSERT OR REPLACE INTO peers VALUES (?,?,?,?)',id,r.nonce,remove?now+minute:r.expires,remove?null:raw);
    await this.schedule();
    return reply(204);
  }
}
