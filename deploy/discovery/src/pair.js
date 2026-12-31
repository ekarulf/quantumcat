import { maxBody, minute, validOpen } from './protocol.js';

// Attachments survive hibernation and disappear with the socket. The
// session tag includes the accepted issue time so a late close from one
// invitation cannot cancel the next invitation for the same identity.
function close(ws) {
  try { ws.close(1000); } catch { /* already disconnected */ }
}

export function closePair(ctx,ws) {
  const {session}=ws.deserializeAttachment();
  close(ws);
  for (const peer of ctx.getWebSockets(session)) {
    if (peer.readyState===WebSocket.OPEN) close(peer);
  }
}

export function withdrawPairs(ctx,id) {
  for (const ws of ctx.getWebSockets(id)) close(ws);
}

export function nextPairExpiry(ctx,now) {
  let next=Infinity;
  for (const ws of ctx.getWebSockets()) {
    if (ws.readyState!==WebSocket.OPEN) continue;
    const {expires}=ws.deserializeAttachment();
    if (expires<=now) close(ws);
    else next=Math.min(next,expires);
  }
  return next;
}

// The last two bits of a 32-byte unpadded base64url value must be zero.
export function validUpgrade(req) {
  const h=req.headers;
  if (req.method!=='GET' || h.has('Origin') || h.get('Upgrade')?.toLowerCase()!=='websocket' ||
      !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(h.get('Qcat-Pair-Channel'))) return false;
  if (h.get('Qcat-Pair-Role')==='client')
    return !h.has('Qcat-Pair-Issued') && !h.has('Qcat-Pair-Signature');
  return h.get('Qcat-Pair-Role')==='server' &&
    /^[0-9]{13}$/.test(h.get('Qcat-Pair-Issued')) && h.get('Qcat-Pair-Signature')?.length===6172;
}

// Directory calls this synchronously with the current signed registration.
// No await between checking the single-use slot and accepting its socket.
export function openPair(ctx,headers,origin,id,row,now) {
  if (!row?.body) return 404;
  const channel=headers.get('Qcat-Pair-Channel');
  const server=headers.get('Qcat-Pair-Role')==='server';
  const issued=Number(headers.get('Qcat-Pair-Issued'));
  if (server) {
    if (Math.abs(now-issued)>30_000) return 409;
    const pub=JSON.parse(row.body).record.publicKey;
    if (!validOpen(headers.get('Qcat-Pair-Signature'),pub,origin,id,channel,issued)) return 403;
  }
  const owner=ctx.getWebSockets(id).find(ws=>{
    if (ws.readyState!==WebSocket.OPEN) return false;
    const info=ws.deserializeAttachment();
    if (info.expires<=now) { close(ws); return false; }
    return info.server;
  });
  let info;
  if (server) {
    if (owner || issued<=row.lastOpen) return 409;
    ctx.storage.sql.exec('UPDATE peers SET lastOpen=? WHERE id=?',issued,id);
    info={server,channel,session:id+':'+issued,expires:Math.min(row.expires,now+2*minute),phase:'waiting'};
  } else {
    const state=owner?.deserializeAttachment();
    if (!state || state.channel!==channel || state.phase!=='waiting') return 404;
    owner.serializeAttachment({...state,phase:'joined'});
    info={server,session:state.session,expires:state.expires};
  }
  const [remote,local]=Object.values(new WebSocketPair());
  ctx.acceptWebSocket(local,[id,info.session]);
  local.serializeAttachment(info);
  return new Response(null,{status:101,webSocket:remote});
}

export function pairMessage(ctx,ws,message) {
  const {server,session,expires}=ws.deserializeAttachment();
  const other=ctx.getWebSockets(session).find(peer=>
    peer.readyState===WebSocket.OPEN && peer.deserializeAttachment().server!==server);
  if (!other || ws.readyState!==WebSocket.OPEN || Date.now()>=expires ||
      !(message instanceof ArrayBuffer) || !message.byteLength || message.byteLength>maxBody)
    return closePair(ctx,ws);
  const owner=server?ws:other;
  const state=owner.deserializeAttachment();
  // Forward one request, at most one client confirmation and one final
  // reply. The server can decline before the comparison is complete.
  // Only the endpoints can distinguish a signed denial from an approval.
  let phase;
  if (server && (state.phase==='requested' || state.phase==='confirmed')) phase='finished';
  else if (!server && state.phase==='joined') phase='requested';
  else if (!server && state.phase==='requested') phase='confirmed';
  else return closePair(ctx,ws);
  owner.serializeAttachment({...state,phase});
  try { other.send(message); } catch { return closePair(ctx,ws); }
  if (server) closePair(ctx,ws);
}
