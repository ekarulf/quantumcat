import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { equalBytes } from '@noble/curves/utils.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { sha512_256, sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export const minute = 60_000;
export const lease = 30 * 24 * 60 * minute;
export const maxBody = 12 * 1024;
export const context = utf8ToBytes('qcat-discovery-v1');
const openContext = utf8ToBytes('qcat-pair-open-v1');
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function peerID(key) {
  const digest = sha512_256(concatBytes(utf8ToBytes('qcat-peer-v1'),key));
  let value = 0, bits = 0, out = 'qpeer:';
  for (const byte of digest) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += alphabet[(value >>> bits) & 31];
    }
  }
  return out + alphabet[(value << (5-bits)) & 31];
}

const encode = raw => btoa(String.fromCharCode(...raw));
function decode(value, size) {
  if (typeof value !== 'string' || value.length !== 4*Math.ceil(size/3)) throw Error();
  const raw = Uint8Array.from(atob(value), ch=>ch.charCodeAt(0));
  if (raw.length !== size || encode(raw) !== value) throw Error();
  return raw;
}

function transportKey(text) {
  const raw = decode(text, 32);
  if (raw[31] >= 128 || (raw[31] === 127 && raw[0] >= 237 &&
      raw.subarray(1,31).every(b => b === 255))) throw Error();
  // The library rejects low-order X25519 points.
  x25519.getSharedSecret(new Uint8Array(32).fill(1),raw);
}

export function challenge(secret, origin, id, issued, previous) {
  const input = JSON.stringify([origin,id,issued,previous]);
  return encode(hmac(sha256, secret, utf8ToBytes(input)));
}

// The one-time invitation stays in the QR fragment. Only its channel
// commitment and the owner's signature are visible at the directory.
export function validOpen(signature, publicKey, origin, id, channel, issued) {
  try {
    const data = utf8ToBytes(JSON.stringify([origin,id,channel,issued]));
    return ml_dsa87.verify(decode(signature,4627),data,decode(publicKey,2592),{context:openContext});
  } catch { return false; }
}

// Rebuild a fixed, flat ASCII representation. Re-encoding the entire envelope
// rejects duplicate fields, extra keys, different number spellings and junk.
export function verify(raw, env, id, method, now, secret, previous) {
  try {
    const parsed = JSON.parse(raw);
    const {v,origin,method:verb,id:peer,publicKey,node,disco,network,region,issued,expires,nonce} = parsed.record;
    const record = {v,origin,method:verb,id:peer,publicKey,node,disco,network,region,issued,expires,nonce};
    const signature = parsed.signature;
    if (v!==1 || origin!==env.ORIGIN || id!==peer || method!==verb ||
        !['PUT','DELETE'].includes(method) ||
        !Number.isSafeInteger(issued) || issued>now || now-issued>=minute ||
        expires!==issued+(method==='PUT'?lease:0) ||
        JSON.stringify({record,signature})!==raw) return 400;
    if (typeof network!=='string' || !['qcat','tailcat','private'].includes(network) ||
        (network==='private' && origin==='https://discover.qcat.dev') ||
        !Number.isSafeInteger(region) || region<=0 || region>2147483647 ||
        !env.REGIONS[network]?.includes(region)) return 422;
    if (!equalBytes(decode(nonce,32), decode(challenge(secret,origin,id,issued,previous),32))) return 409;
    const pub = decode(publicKey,2592);
    if (peerID(pub)!==id || node===disco) return 400;
    transportKey(node);
    transportKey(disco);
    if (!ml_dsa87.verify(decode(signature,4627),utf8ToBytes(JSON.stringify(record)),pub,{context})) return 403;
    return record;
  } catch { return 400; }
}
