/* Verdictlog verification core: plain JS, no build step, no network access of its own.
 * Shared by the console (served by the ledger) and the standalone verify page
 * (`verdictlog verify-page`), which auditors open from their own computer.
 * Hashes, chain links, Ed25519 signatures, RFC 6962 Merkle roots, reviewer passkey
 * signatures, witness cosignatures and the ledger's signed key changes. */
"use strict";

// ---------- crypto (independent of the server) ----------
const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
const concat = (...parts) => { const n = parts.reduce((a, p) => a + p.length, 0); const o = new Uint8Array(n); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; };

function canonical(v) {
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  if (v && typeof v === "object") return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
  if (typeof v === "number" && !Number.isInteger(v)) throw new Error("float in canonical data");
  return JSON.stringify(v);
}
const leafHash = (entryBytes) => sha256(concat(new Uint8Array([0]), entryBytes));
const nodeHash = (l, r) => sha256(concat(new Uint8Array([1]), l, r));
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

async function merkleRoot(leaves) {
  if (!leaves.length) return sha256(new Uint8Array());
  let level = leaves;
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i + 1 < level.length; i += 2) next.push(await nodeHash(level[i], level[i + 1]));
    if (level.length % 2) next.push(level[level.length - 1]);
    level = next;
  }
  return level[0];
}

async function verifyInclusion(index, size, leaf, proof, root) {
  if (index < 0 || index >= size) return false;
  let fn = index, sn = size - 1, r = leaf;
  for (const p of proof) {
    if (sn === 0) return false;
    if (fn & 1 || fn === sn) {
      r = await nodeHash(p, r);
      while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; }
    } else r = await nodeHash(r, p);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && eq(r, root);
}

// ---------- reviewer signatures (see verdictlog/reviewers.py) ----------
const REVIEW_DOMAIN = "verdictlog.review/v2\n";
const b64d = (t) => { t = t.replace(/-/g, "+").replace(/_/g, "/"); t += "=".repeat((4 - (t.length % 4)) % 4); return Uint8Array.from(atob(t), (c) => c.charCodeAt(0)); };
const b64e = (b) => { b = new Uint8Array(b); let t = ""; for (const x of b) t += String.fromCharCode(x); return btoa(t).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const reviewBody = (ev) => Object.fromEntries(Object.entries(ev).filter(([k]) => k !== "attestation"));
// What a reviewer signs: domain, the log it is for ("org/stream"), then the canonical event.
const reviewInput = (body, org, stream) => enc.encode(`${REVIEW_DOMAIN}${org}/${stream}\n` + canonical(body));
const reviewChallenge = async (ev, org, stream) => b64e(await sha256(reviewInput(reviewBody(ev), org, stream)));

// ECDSA signatures from authenticators are ASN.1 DER; WebCrypto wants raw r||s.
function derToRaw(der) {
  let i = 2;
  if (der[0] !== 0x30) throw new Error("not DER");
  if (der[1] & 0x80) i += der[1] & 0x7f;
  const int = () => {
    if (der[i++] !== 2) throw new Error("not DER");
    const len = der[i++]; let v = der.slice(i, i + len); i += len;
    while (v.length > 32 && v[0] === 0) v = v.slice(1);
    if (v.length > 32) throw new Error("bad integer");
    const o = new Uint8Array(32); o.set(v, 32 - v.length); return o;
  };
  const r = int(), sv = int();
  return concat(r, sv);
}

// W3C WebAuthn assertion checks against one enrollment. true / false / null (browser can't check).
async function passkeyOk(att, body, enr, org, stream) {
  try {
    const cdj = b64d(att.client_data_json), cd = JSON.parse(new TextDecoder().decode(cdj)), ad = b64d(att.authenticator_data);
    const challenge = b64e(await sha256(reviewInput(body, org, stream)));
    if (cd.type !== "webauthn.get" || cd.challenge !== challenge || cd.crossOrigin) return false;
    if (ad.length < 37 || !(ad[32] & 0x01) || !(ad[32] & 0x04)) return false;
    if (!eq(ad.slice(0, 32), await sha256(enc.encode(enr.rp_id || ""))) || cd.origin !== enr.origin) return false;
    if (hex(await sha256(b64d(att.credential_id))) !== enr.credential_id_sha256) return false;
    const data = concat(ad, await sha256(cdj)), sig = b64d(att.signature), spki = b64d(att.public_key);
    if (String(enr.webauthn_alg) === "-8") {
      if (!(await ed25519Support())) return null;
      try {
        const k = await crypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, ["verify"]);
        return await crypto.subtle.verify({ name: "Ed25519" }, k, sig, data);
      } catch { return false; }
    }
    const k = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, k, derToRaw(sig), data);
  } catch { return false; }
}

// Check one signed review against what was enrolled for its reviewer before it.
async function checkReviewSig(ev, enrollments, org, stream) {
  const att = ev.attestation;
  if (!att) return undefined;
  if (att.alg === "ed25519") {
    const ok = await edVerify(att.key, reviewInput(reviewBody(ev), org, stream), att.sig);
    return ok === null ? null : ok && enrollments.some((a) => a.public_key === att.key);
  }
  if (att.alg === "webauthn") {
    const results = [];
    for (const a of enrollments.filter((a) => a.webauthn_public_key === att.public_key)) results.push(await passkeyOk(att, reviewBody(ev), a, org, stream));
    return results.includes(true) ? true : results.includes(null) ? null : false;
  }
  return false;
}

// Walk the records in order: a review signature only counts if its key was enrolled for that reviewer earlier.
async function reviewSigStatus(recs) {
  const enrolled = {}, status = {};
  for (const r of recs) {
    const e = r.entry.event;
    if (e.type === "reviewer.enrolled") { (enrolled[e.subject] ||= []).push(e.attrs || {}); continue; }
    if (!e.attestation) continue;
    status[r.entry.seq] = await checkReviewSig(e, enrolled[e.actor.id] || [], r.entry.org, r.entry.stream);
  }
  return status;
}

// Whether this browser can check Ed25519 at all: probed once with a known-good key (RFC 8032 test 1).
let ed25519Supported = null;
async function ed25519Support() {
  if (ed25519Supported === null) {
    try {
      await crypto.subtle.importKey("raw", unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        { name: "Ed25519" }, false, ["verify"]);
      ed25519Supported = true;
    } catch { ed25519Supported = false; }
  }
  return ed25519Supported;
}
// true / false, or null only when the browser has no Ed25519. A missing or malformed key or
// signature is a failure, never "can't check" (that would let forged data pass).
async function edVerify(pubHex, msg, sigHex) {
  if (!(await ed25519Support())) return null;
  if (typeof pubHex !== "string" || !/^[0-9a-f]{64}$/.test(pubHex)) return false;
  if (typeof sigHex !== "string" || !/^[0-9a-f]{128}$/.test(sigHex)) return false;
  try {
    const key = await crypto.subtle.importKey("raw", unhex(pubHex), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, unhex(sigHex), msg);
  } catch { return false; }
}


// ---------- the ledger's signed key changes (see verdictlog/keys.py) ----------
const keyIdOf = async (pubHex) => hex(await sha256(unhex(pubHex))).slice(0, 16);
// Extend trusted keys ({key_id: hex}) with every key a chain of rotation statements vouches for:
// each statement signed by an accepted (previous) key and by the new key itself. A key that signed
// two different successors counts as compromised: neither successor is accepted.
async function followRotations(trusted, statements) {
  const keys = { ...trusted }, problems = [], good = [];
  for (const st of Array.isArray(statements) ? statements : []) {
    const b = st && st.body;
    if (!b || b.kind !== "key_rotation" || b.algorithm !== "Ed25519" || typeof b.previous_key_id !== "string") continue;
    if (typeof b.public_key !== "string" || !/^[0-9a-f]{64}$/.test(b.public_key)) continue;
    if (b.key_id !== (await keyIdOf(b.public_key))) continue;
    good.push(st);
  }
  const succ = {};
  for (const st of good) (succ[st.body.previous_key_id] ||= new Set()).add(st.body.key_id);
  for (let changed = true; changed;) {
    changed = false;
    for (const st of good) {
      const b = st.body, prev = b.previous_key_id, nk = b.key_id;
      if (!(prev in keys) || nk in keys) continue;
      const d = await sha256(enc.encode(canonical(b)));
      if ((await edVerify(keys[prev], d, st.signature)) !== true || (await edVerify(b.public_key, d, st.new_key_signature)) !== true) continue;
      if (succ[prev].size > 1) {
        const m = `key ${prev} signed more than one successor key; none of them is accepted (key compromise?)`;
        if (!problems.includes(m)) problems.push(m);
        continue;
      }
      keys[nk] = b.public_key; changed = true;
    }
  }
  return { keys, problems };
}

// ---------- the checks themselves ----------
// Every record: org/stream, sequence, chain link, content hash, Merkle leaf, ledger signature.
// Returns { bad, sigUnchecked, leaves }; bad is the first problem found, or null.
async function checkRecords(recs, keys, org, name, onProgress) {
  let prev = "0".repeat(64), sigUnchecked = false;
  const leaves = [];
  for (let i = 0; i < recs.length; i++) {
    const r = recs[i], e = r.entry, bytes = enc.encode(canonical(e));
    const h = await sha256(bytes), leaf = await leafHash(bytes);
    leaves.push(leaf);
    let bad = null;
    if (e.org !== org || e.stream !== name) bad = `record ${i + 1}: belongs to ${e.org}/${e.stream}, not ${org}/${name}`;
    else if (e.seq !== i + 1) bad = `record ${i + 1}: sequence gap`;
    else if (e.prev_hash !== prev) bad = `record ${i + 1}: chain link broken`;
    else if (hex(h) !== r.entry_hash) bad = `record ${i + 1}: content does not match its hash (altered)`;
    else if (hex(leaf) !== r.leaf_hash) bad = `record ${i + 1}: Merkle leaf mismatch`;
    else {
      const ok = await edVerify(keys[r.key_id], h, r.signature);
      if (ok === false) bad = `record ${i + 1}: signature invalid or from a key you don't trust`;
      if (ok === null) sigUnchecked = true;
    }
    if (bad) return { bad, sigUnchecked, leaves };
    prev = r.entry_hash;
    if (onProgress && i % 25 === 0) await onProgress(i + 1, recs.length);
  }
  return { bad: null, sigUnchecked, leaves };
}

// The latest checkpoint: signed by a trusted key, for this stream, and its Merkle root and chain head
// match the records. Returns { forUs, sigOk, rootOk }.
async function checkCheckpoint(cp, keys, recs, leaves, org, name) {
  const b = cp.body || {}, size = b.tree_size;
  const forUs = b.kind === "checkpoint" && b.org === org && b.stream === name && b.key_id === cp.key_id && Number.isInteger(size) && size >= 1;
  const sigOk = forUs ? await edVerify(keys[cp.key_id], await sha256(enc.encode(canonical(b))), cp.signature) : false;
  const root = forUs && size <= leaves.length ? await merkleRoot(leaves.slice(0, size)) : null;
  const rootOk = !!root && hex(root) === b.root_hash && recs[size - 1]?.entry_hash === b.chain_head;
  return { forUs, sigOk, rootOk };
}

// One witness cosignature: from a trusted witness key, naming exactly this checkpoint.
async function checkCosignature(cp, cos, witnessKeys) {
  const b = cp.body, cb = cos && cos.body;
  if (!cb || cb.kind !== "cosignature" || cb.witness_key_id !== cos.key_id) return false;
  if (cb.checkpoint_hash !== hex(await sha256(enc.encode(canonical(b))))) return false;
  if (cb.tree_size !== b.tree_size || cb.root_hash !== b.root_hash) return false;
  if (cb.origin !== `${b.log_origin || ""}/${b.org || ""}/${b.stream || ""}`) return false;
  return (await edVerify(witnessKeys[cos.key_id], await sha256(enc.encode(canonical(cb))), cos.signature)) === true;
}
// Distinct trusted witnesses that validly cosigned the checkpoint.
async function countCosignatures(cp, witnessKeys) {
  const ok = new Set();
  for (const c of cp.cosignatures || []) if (await checkCosignature(cp, c, witnessKeys)) ok.add(c.key_id);
  return ok.size;
}
// Does the log contain what a witness cosigned (size and root)?
async function containsWitnessed(leaves, size, rootHex) {
  return Number.isInteger(size) && size >= 1 && size <= leaves.length && hex(await merkleRoot(leaves.slice(0, size))) === rootHex;
}
