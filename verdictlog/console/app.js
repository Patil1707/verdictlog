/* Verdictlog console. Plain JS, no build step.
 * The API key stays in this tab's sessionStorage and is sent only to this server.
 * Verification (hashes, chain, Ed25519 signatures, RFC 6962 Merkle proofs) runs here,
 * in the browser, so the server does not have to be trusted. */
"use strict";

const $app = document.getElementById("app");
const $crumbs = document.getElementById("crumbs");
const $signout = document.getElementById("signout");
// One-click sign-in for `verdictlog demo`: the key arrives in the URL fragment (never sent to
// the server), is kept for this tab only, and is removed from the address bar straight away.
if (location.hash.startsWith("#key=")) {
  const k = decodeURIComponent(location.hash.slice(5));
  if (/^vl_[0-9a-f]{12}_[A-Za-z0-9_-]{20,}$/.test(k)) sessionStorage.setItem("vl_key", k);
  history.replaceState(null, "", location.pathname + location.search + "#/");
}
const state = { key: sessionStorage.getItem("vl_key") || "", records: {}, reports: {} };

// ---------- helpers ----------
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtTime = (s) => (s ? s.replace("T", " ").slice(0, 19) + " UTC" : "");
const mins = (ms) => (ms == null ? "—" : (ms / 60000).toFixed(1) + " min");
const short = (h, n = 12) => (h ? h.slice(0, n) + "…" : "—");
const outcomePill = (o) => !o ? "" : `<span class="pill ${o === "deny" || o === "partial" ? "bad" : o === "approve" ? "good" : "muted"}">${esc(o)}</span>`;
const sevPill = (s) => `<span class="pill ${s === "high" ? "bad" : s === "medium" ? "warn" : "muted"}">${esc(s)}</span>`;

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { Authorization: `Bearer ${state.key}`, ...(opts.headers || {}) } });
  if (r.status === 401) { signOut(); throw new Error("API key rejected"); }
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof body.detail === "string" ? body.detail : `HTTP ${r.status}`);
  return body;
}

async function allRecords(stream, onProgress) {
  let out = [], after = 0;
  for (;;) {
    const page = await api(`/v1/streams/${encodeURIComponent(stream)}/records?after=${after}&limit=5000`);
    out = out.concat(page.records);
    if (onProgress) onProgress(out.length);
    if (!page.next_after) return out;
    after = page.next_after;
  }
}

function signOut() {
  sessionStorage.removeItem("vl_key");
  state.key = ""; state.records = {}; state.reports = {};
  location.hash = "#/";
  route();
}
$signout.addEventListener("click", signOut);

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
const REVIEW_DOMAIN = "verdictlog.review/v1\n";
const b64d = (t) => { t = t.replace(/-/g, "+").replace(/_/g, "/"); t += "=".repeat((4 - (t.length % 4)) % 4); return Uint8Array.from(atob(t), (c) => c.charCodeAt(0)); };
const b64e = (b) => { b = new Uint8Array(b); let t = ""; for (const x of b) t += String.fromCharCode(x); return btoa(t).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };
const reviewBody = (ev) => Object.fromEntries(Object.entries(ev).filter(([k]) => k !== "attestation"));
const reviewChallenge = async (ev) => b64e(await sha256(enc.encode(REVIEW_DOMAIN + canonical(reviewBody(ev)))));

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
async function passkeyOk(att, body, enr) {
  try {
    const cdj = b64d(att.client_data_json), cd = JSON.parse(new TextDecoder().decode(cdj)), ad = b64d(att.authenticator_data);
    const challenge = b64e(await sha256(enc.encode(REVIEW_DOMAIN + canonical(body))));
    if (cd.type !== "webauthn.get" || cd.challenge !== challenge || cd.crossOrigin) return false;
    if (ad.length < 37 || !(ad[32] & 0x01) || !(ad[32] & 0x04)) return false;
    if (!eq(ad.slice(0, 32), await sha256(enc.encode(enr.rp_id || ""))) || cd.origin !== enr.origin) return false;
    if (hex(await sha256(b64d(att.credential_id))) !== enr.credential_id_sha256) return false;
    const data = concat(ad, await sha256(cdj)), sig = b64d(att.signature), spki = b64d(att.public_key);
    if (String(enr.webauthn_alg) === "-8") {
      try {
        const k = await crypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, ["verify"]);
        return await crypto.subtle.verify({ name: "Ed25519" }, k, sig, data);
      } catch { return null; }
    }
    const k = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, k, derToRaw(sig), data);
  } catch { return false; }
}

// Check one signed review against what was enrolled for its reviewer before it.
async function checkReviewSig(ev, enrollments = []) {
  const att = ev.attestation;
  if (!att) return undefined;
  if (att.alg === "ed25519") {
    const ok = await edVerify(att.key, enc.encode(REVIEW_DOMAIN + canonical(reviewBody(ev))), att.sig);
    return ok === null ? null : ok && enrollments.some((a) => a.public_key === att.key);
  }
  if (att.alg === "webauthn") {
    const results = [];
    for (const a of enrollments.filter((a) => a.webauthn_public_key === att.public_key)) results.push(await passkeyOk(att, reviewBody(ev), a));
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
    status[r.entry.seq] = await checkReviewSig(e, enrolled[e.actor.id] || []);
  }
  return status;
}

let ed25519Supported = null;
async function edVerify(pubHex, msg, sigHex) {
  try {
    const key = await crypto.subtle.importKey("raw", unhex(pubHex), { name: "Ed25519" }, false, ["verify"]);
    ed25519Supported = true;
    return await crypto.subtle.verify({ name: "Ed25519" }, key, unhex(sigHex), msg);
  } catch (e) {
    if (ed25519Supported === null) ed25519Supported = false;
    return null; // browser cannot check Ed25519
  }
}

// ---------- views ----------
function crumbs(parts) {
  $crumbs.innerHTML = parts.map(([t, href]) => (href ? `<a href="${href}">${esc(t)}</a>` : esc(t))).join(" &nbsp;/&nbsp; ");
}

function viewConnect(err) {
  crumbs([]);
  $signout.classList.add("hidden");
  $app.innerHTML = `
  <div class="connect">
    <h1>Connect to this ledger</h1>
    <p class="sub">Paste an API key with <span class="mono">records:read</span> scope. It is kept only in this browser tab.</p>
    <form class="card" id="cf">
      <label for="key" class="hint">API key</label>
      <input id="key" type="password" autocomplete="off" placeholder="vl_…" required>
      ${err ? `<p class="error">${esc(err)}</p>` : ""}
      <div class="row" style="margin-top:14px"><button type="submit">Connect</button></div>
      <p class="hint" style="margin-top:16px">Trying it out? Run <span class="mono">verdictlog demo</span>; it prints a key.</p>
    </form>
  </div>`;
  document.getElementById("cf").addEventListener("submit", async (e) => {
    e.preventDefault();
    state.key = document.getElementById("key").value.trim();
    try { await api("/v1/streams"); sessionStorage.setItem("vl_key", state.key); route(); }
    catch (er) { state.key = ""; viewConnect(er.message); }
  });
}

async function viewStreams() {
  crumbs([["Streams"]]);
  const { streams } = await api("/v1/streams");
  $app.innerHTML = `
  <h1>Streams</h1>
  <p class="sub">Each stream is an append-only log of AI decisions.</p>
  <div class="card">${streams.length ? `
    <table><tr><th>Stream</th><th>Profile</th><th>Records</th><th>Head</th><th>Created</th></tr>
    ${streams.map((s) => `<tr class="click" data-href="#/s/${encodeURIComponent(s.name)}">
      <td><strong>${esc(s.name)}</strong></td><td><span class="pill info">${esc(s.profile)}</span></td>
      <td>${s.size}</td><td class="mono">${short(s.head_hash)}</td><td>${fmtTime(s.created_at)}</td></tr>`).join("")}
    </table>` : `<div class="empty">No streams yet. Create one with <span class="mono">verdictlog create-stream</span>.</div>`}
  </div>`;
  bindRows();
}

function tabs(name, on) {
  const n = encodeURIComponent(name);
  const t = [["overview", "Overview", `#/s/${n}`], ["records", "Records", `#/s/${n}/records`], ["verify", "Verify", `#/s/${n}/verify`], ["signoff", "Reviewer sign-off", `#/s/${n}/signoff`]];
  return `<div class="tabs">${t.map(([k, l, h]) => `<a href="${h}" class="${k === on ? "on" : ""}">${l}</a>`).join("")}</div>`;
}

async function report(name, fresh) {
  if (fresh || !state.reports[name]) state.reports[name] = await api(`/v1/streams/${encodeURIComponent(name)}/report`);
  return state.reports[name];
}

async function viewOverview(name) {
  crumbs([["Streams", "#/"], [name]]);
  const [stream, rep] = await Promise.all([api(`/v1/streams/${encodeURIComponent(name)}`), report(name, true)]);
  const r = rep.body.report, cp = r.checkpoint;
  const cos = cp?.cosignatures || [];
  const n = encodeURIComponent(name);
  $app.innerHTML = `
  <h1>${esc(name)}</h1>
  <p class="sub"><span class="pill info">${esc(stream.profile)}</span> &nbsp;${stream.size} records · head <span class="mono">${short(stream.head_hash, 16)}</span></p>
  ${tabs(name, "overview")}
  ${r.verified
    ? `<div class="banner good"><span class="ic">✓</span><div><strong>Server check passed for all ${r.records_verified} records.</strong> Don't take the server's word for it: <a href="#/s/${n}/verify">verify in your browser</a>.</div></div>`
    : `<div class="banner bad"><span class="ic">✗</span><div><strong>Integrity failure:</strong> ${esc(r.error)}. Records after #${r.records_verified} cannot be trusted.</div></div>`}
  <div class="grid">
    <div class="tile"><div class="v">${r.subjects}</div><div class="l">cases (subjects)</div></div>
    <div class="tile"><div class="v">${r.finalized}</div><div class="l">final decisions</div></div>
    <div class="tile"><div class="v">${r.adverse}</div><div class="l">denials / partial (${r.adverse_ai_involved} AI-involved)</div></div>
    <div class="tile"><div class="v">${r.human_overrides_of_ai}</div><div class="l">humans overrode the AI</div></div>
    <div class="tile"><div class="v">${mins(r.median_review_ms)}</div><div class="l">median human review</div></div>
    ${r.reviews ? `<div class="tile"><div class="v">${r.signed_reviews} / ${r.reviews}</div><div class="l">reviews signed by the reviewer</div></div>` : ""}
  </div>
  <div class="two">
    <div class="card">
      <h2>Compliance findings <span class="hint">· ${esc(r.profile)}</span></h2>
      ${r.findings.length ? `<table><tr><th>Rule</th><th>Severity</th><th>Cases</th></tr>
        ${r.findings.map((f) => `<tr><td>${esc(f.title)}${f.reference ? `<div class="hint">${esc(f.reference)}</div>` : ""}${f.count ? `<div class="hint">${f.subjects.slice(0, 8).map((s) => `<a href="#/s/${n}/subject/${encodeURIComponent(s)}">${esc(s)}</a>`).join(", ")}${f.count > 8 ? " …" : ""}</div>` : ""}</td>
          <td>${f.count ? sevPill(f.severity) : `<span class="pill good">ok</span>`}</td><td>${f.count}</td></tr>`).join("")}</table>`
        : `<div class="empty">This profile has no rules.</div>`}
      <h2 style="margin-top:20px">AI model versions</h2>
      ${Object.keys(r.model_versions).length ? `<table>${Object.entries(r.model_versions).map(([v, c]) => `<tr><td class="mono">${esc(v)}</td><td>${c} cases</td></tr>`).join("")}</table>` : `<div class="hint">None recorded.</div>`}
    </div>
    <div class="card">
      <h2>Latest checkpoint</h2>
      ${cp ? `<dl class="kv">
        <dt>Tree size</dt><dd>${cp.body.tree_size} records</dd>
        <dt>Merkle root</dt><dd class="mono">${esc(cp.body.root_hash)}</dd>
        <dt>Issued</dt><dd>${fmtTime(cp.body.issued_at)}</dd>
        <dt>Origin</dt><dd class="mono">${esc(cp.body.log_origin || "")}/${esc(cp.body.org)}/${esc(cp.body.stream)}</dd>
        <dt>Signed by key</dt><dd class="mono">${esc(cp.key_id)}</dd>
        <dt>Witnesses</dt><dd>${cos.length ? cos.map((c) => `<span class="pill good">cosigned</span> <span class="mono">${esc(c.key_id)}</span><div class="hint">${esc(c.witness_url)} · ${fmtTime(c.body.witnessed_at)}</div>`).join("")
          : `<span class="pill ${cp.witness_status === "none" ? "muted" : "warn"}">${esc(cp.witness_status === "none" ? "no witness configured" : cp.witness_status)}</span>`}</dd>
      </dl>` : `<div class="empty">No checkpoint yet. One is made automatically when new records arrive.</div>`}
      <div class="row" style="margin-top:14px"><button id="mkcp" class="ghost" type="button">Checkpoint now</button><span id="cpmsg" class="hint"></span></div>
    </div>
  </div>`;
  document.getElementById("mkcp").addEventListener("click", async () => {
    const msg = document.getElementById("cpmsg");
    try { await api(`/v1/streams/${n}/checkpoints`, { method: "POST" }); viewOverview(name); }
    catch (e) { msg.textContent = e.message; msg.className = "error"; }
  });
}

function actorText(a) {
  if (a.type === "ai") return `AI · ${esc(a.model)} ${esc(a.model_version)}`;
  if (a.type === "human") return `${esc(a.role || "human")} · ${esc(a.id)}`;
  return `system · ${esc(a.id)}`;
}

async function viewRecords(name, query) {
  crumbs([["Streams", "#/"], [name, `#/s/${encodeURIComponent(name)}`], ["Records"]]);
  const n = encodeURIComponent(name);
  $app.innerHTML = `<h1>${esc(name)}</h1>${tabs(name, "records")}<div class="card"><div class="empty">Loading records…</div></div>`;
  const recs = state.records[name] = await allRecords(name);
  const q = (query.get("q") || "").toLowerCase();
  const page = Math.max(0, parseInt(query.get("p") || "0", 10));
  const rows = recs.filter((r) => !q || r.entry.event.subject.toLowerCase().includes(q) || r.entry.event.type.includes(q)).reverse();
  const per = 50, slice = rows.slice(page * per, page * per + per);
  $app.innerHTML = `
  <h1>${esc(name)}</h1>${tabs(name, "records")}
  <div class="card">
    <form id="sf" class="row" style="margin-bottom:12px"><input type="search" id="q" placeholder="Filter by case or event type" value="${esc(q)}" style="max-width:360px"><button class="ghost" type="submit">Filter</button></form>
    ${slice.length ? `<table><tr><th>#</th><th>Received</th><th>Event</th><th>Case</th><th>Actor</th><th>Outcome</th></tr>
      ${slice.map((r) => { const e = r.entry.event; return `<tr class="click" data-href="#/s/${n}/r/${r.entry.seq}">
        <td>${r.entry.seq}</td><td class="when">${fmtTime(r.entry.received_at)}</td><td>${esc(e.type)}</td>
        <td><a href="#/s/${n}/subject/${encodeURIComponent(e.subject)}">${esc(e.subject)}</a></td>
        <td>${actorText(e.actor)}</td><td>${outcomePill(e.outcome)}</td></tr>`; }).join("")}</table>`
      : `<div class="empty">No matching records.</div>`}
    <div class="pager"><span>${rows.length} records</span><span class="row">
      ${page > 0 ? `<a href="#/s/${n}/records?q=${encodeURIComponent(q)}&p=${page - 1}">← Newer</a>` : ""}
      ${(page + 1) * per < rows.length ? `<a href="#/s/${n}/records?q=${encodeURIComponent(q)}&p=${page + 1}">Older →</a>` : ""}</span></div>
  </div>`;
  document.getElementById("sf").addEventListener("submit", (e) => {
    e.preventDefault();
    location.hash = `#/s/${n}/records?q=${encodeURIComponent(document.getElementById("q").value.trim())}`;
  });
  bindRows();
}

async function viewSubject(name, subject) {
  const n = encodeURIComponent(name);
  crumbs([["Streams", "#/"], [name, `#/s/${n}`], ["Case " + subject]]);
  const [recs, rep] = await Promise.all([state.records[name] ? state.records[name] : allRecords(name), report(name)]);
  state.records[name] = recs;
  const events = recs.filter((r) => r.entry.event.subject === subject);
  const flags = rep.body.report.findings.filter((f) => f.subjects.includes(subject));
  const sigs = await reviewSigStatus(recs);
  const label = (t) => ({ "review.evidence_viewed": "opened evidence" }[t] || t.replace("decision.", ""));
  const sigText = (r) => {
    const e = r.entry.event;
    if (e.type !== "decision.reviewed") return "";
    const st = sigs[r.entry.seq];
    if (st === undefined) return ` · <span class="pill bad">not signed by reviewer</span>`;
    if (st === null) return ` · <span class="pill">signed (this browser can't check)</span>`;
    return st ? ` · <span class="pill good">signed by reviewer ✓</span>` : ` · <span class="pill bad">reviewer signature invalid or key not enrolled</span>`;
  };
  $app.innerHTML = `
  <h1>Case ${esc(subject)}</h1>
  <p class="sub">${events.length} records · ${flags.length ? flags.map((f) => `${sevPill(f.severity)} ${esc(f.title)}`).join(" &nbsp;") : `<span class="pill good">no findings</span>`}</p>
  <div class="card"><h2>What happened, in order</h2>
  <ul class="timeline">${events.map((r) => { const e = r.entry.event; return `<li>
    <span class="dot ${esc(e.actor.type)}"></span>
    <div class="when">#${r.entry.seq} · ${fmtTime(r.entry.received_at)}</div>
    <div><strong>${esc(label(e.type))}</strong> ${e.type === "review.evidence_viewed" ? "" : outcomePill(e.outcome)} by ${actorText(e.actor)}
      ${e.type === "review.evidence_viewed" ? ` · ${Object.keys(e.evidence || {}).map(esc).join(", ")}${e.duration_ms != null ? ` for ${mins(e.duration_ms)}` : ""}`
        : e.duration_ms != null ? ` · reviewed for ${mins(e.duration_ms)}` : ""}${e.confidence ? ` · confidence ${esc(e.confidence)}` : ""}${sigText(r)}</div>
    ${e.policy ? `<div class="hint">Policy ${esc(e.policy.id)} v${esc(e.policy.version)}${e.reasons?.length ? " · " + e.reasons.map(esc).join(", ") : ""}</div>` : ""}
    <div class="hint"><a href="#/s/${n}/r/${r.entry.seq}">record</a> · <span class="mono">${short(r.entry_hash, 20)}</span></div></li>`; }).join("")}</ul></div>`;
}

async function viewRecord(name, seq) {
  const n = encodeURIComponent(name);
  crumbs([["Streams", "#/"], [name, `#/s/${n}`], ["Record #" + seq]]);
  const r = await api(`/v1/streams/${n}/records/${seq}`);
  $app.innerHTML = `
  <h1>Record #${seq}</h1>
  <p class="sub">Case <a href="#/s/${n}/subject/${encodeURIComponent(r.entry.event.subject)}">${esc(r.entry.event.subject)}</a> · ${fmtTime(r.entry.received_at)}</p>
  <div class="two">
    <div class="card"><h2>Exact signed content</h2><pre>${esc(JSON.stringify(r.entry, null, 2))}</pre></div>
    <div class="card"><h2>Proof</h2>
      <dl class="kv"><dt>Entry hash</dt><dd class="mono">${esc(r.entry_hash)}</dd><dt>Merkle leaf</dt><dd class="mono">${esc(r.leaf_hash)}</dd>
      <dt>Previous hash</dt><dd class="mono">${esc(r.entry.prev_hash)}</dd><dt>Signing key</dt><dd class="mono">${esc(r.key_id)}</dd>
      <dt>Signature</dt><dd class="mono">${esc(r.signature)}</dd></dl>
      <div class="row" style="margin-top:16px"><button id="prove" type="button">Prove it's in the log</button></div>
      <ul class="checks" id="pres" style="margin-top:12px"></ul>
    </div>
  </div>`;
  document.getElementById("prove").addEventListener("click", async (ev) => {
    ev.target.disabled = true;
    const out = document.getElementById("pres");
    const line = (ok, text) => { out.insertAdjacentHTML("beforeend", `<li><span class="st ${ok === true ? "ok" : ok === false ? "no" : "wait"}">${ok === true ? "✓" : ok === false ? "✗" : "–"}</span><span>${text}</span></li>`); };
    try {
      const keys = Object.fromEntries((await api("/v1/keys")).keys.map((k) => [k.key_id, k.public_key]));
      const bytes = enc.encode(canonical(r.entry));
      const h = await sha256(bytes);
      line(hex(h) === r.entry_hash, "Content matches its hash (recomputed here)");
      const sig = await edVerify(keys[r.key_id], h, r.signature);
      line(sig, sig === null ? "Signature: this browser can't check Ed25519; use <span class='mono'>verdictlog verify</span>" : "Signed by ledger key " + esc(r.key_id));
      const leaf = await leafHash(bytes);
      const p = await api(`/v1/streams/${n}/proofs/inclusion?seq=${seq}`);
      const cpOk = await edVerify(keys[p.checkpoint.key_id], await sha256(enc.encode(canonical(p.checkpoint.body))), p.checkpoint.signature);
      line(cpOk, `Checkpoint at size ${p.checkpoint.body.tree_size} is signed by the ledger`);
      const inc = await verifyInclusion(seq - 1, p.tree_size, leaf, p.proof.map(unhex), unhex(p.checkpoint.body.root_hash));
      line(inc, `Included in that checkpoint (Merkle proof, ${p.proof.length} hashes)`);
      const cos = p.checkpoint.cosignatures || [];
      line(cos.length ? true : null, cos.length ? `Cosigned by ${cos.length} outside witness(es): ${cos.map((c) => esc(c.key_id)).join(", ")}` : "No outside witness cosignature on this checkpoint");
    } catch (e) { line(false, esc(e.message)); }
  });
}

async function viewVerify(name) {
  const n = encodeURIComponent(name);
  crumbs([["Streams", "#/"], [name, `#/s/${n}`], ["Verify"]]);
  $app.innerHTML = `
  <h1>${esc(name)}</h1>${tabs(name, "verify")}
  <div class="banner info"><span class="ic">ⓘ</span><div>This re-checks <strong>every</strong> record in your browser: hashes, chain links, signatures and the Merkle root of the latest signed checkpoint. Nothing here relies on the server's own claims.</div></div>
  <div class="card">
    <div class="row"><button id="run" type="button">Verify in this browser</button><span class="hint" id="stat"></span></div>
    <div class="progress"><div id="bar"></div></div>
    <ul class="checks" id="res"></ul>
    <p class="hint" style="margin-top:14px">For audits, also run the command-line verifier with keys you pin yourself:<br>
    <span class="mono">verdictlog verify --base ${esc(location.origin)} --stream ${esc(name)} --api-key … --witness-keys witness.json --min-cosignatures 1</span></p>
  </div>`;
  document.getElementById("run").addEventListener("click", async (ev) => {
    ev.target.disabled = true;
    const res = document.getElementById("res"), stat = document.getElementById("stat"), bar = document.getElementById("bar");
    res.innerHTML = "";
    const line = (ok, text) => res.insertAdjacentHTML("beforeend", `<li><span class="st ${ok === true ? "ok" : ok === false ? "no" : "wait"}">${ok === true ? "✓" : ok === false ? "✗" : "–"}</span><span>${text}</span></li>`);
    try {
      const keys = Object.fromEntries((await api("/v1/keys")).keys.map((k) => [k.key_id, k.public_key]));
      line(true, `Fetched ${Object.keys(keys).length} ledger public key(s)`);
      const recs = await allRecords(name, (c) => (stat.textContent = `downloaded ${c} records…`));
      state.records[name] = recs;
      let prev = "0".repeat(64), bad = null, sigUnchecked = false;
      const leaves = [];
      for (let i = 0; i < recs.length; i++) {
        const r = recs[i], e = r.entry, bytes = enc.encode(canonical(e));
        const h = await sha256(bytes);
        const leaf = await leafHash(bytes);
        leaves.push(leaf);
        if (e.seq !== i + 1) bad = `record ${i + 1}: sequence gap`;
        else if (e.prev_hash !== prev) bad = `record ${i + 1}: chain link broken`;
        else if (hex(h) !== r.entry_hash) bad = `record ${i + 1}: content does not match its hash (altered)`;
        else if (hex(leaf) !== r.leaf_hash) bad = `record ${i + 1}: Merkle leaf mismatch`;
        else {
          const ok = await edVerify(keys[r.key_id], h, r.signature);
          if (ok === false) bad = `record ${i + 1}: signature invalid or unknown key`;
          if (ok === null) sigUnchecked = true;
        }
        if (bad) break;
        prev = r.entry_hash;
        if (i % 25 === 0) { bar.style.width = `${Math.round((100 * i) / recs.length)}%`; stat.textContent = `checked ${i + 1} of ${recs.length}`; await new Promise((ok) => setTimeout(ok)); }
      }
      bar.style.width = "100%";
      if (bad) { line(false, `<strong>Tampering detected.</strong> ${esc(bad)}`); stat.textContent = "failed"; return; }
      line(true, `All ${recs.length} records: content hashes and chain links intact`);
      line(sigUnchecked ? null : true, sigUnchecked ? "This browser can't check Ed25519 signatures; use the command-line verifier" : `All ${recs.length} signatures valid`);
      const rs = Object.values(await reviewSigStatus(recs));
      if (rs.length) {
        const badSigs = rs.filter((x) => x === false).length, unchecked = rs.filter((x) => x === null).length;
        line(badSigs ? false : unchecked ? null : true, badSigs ? `${badSigs} reviewer signature(s) invalid or from a key not enrolled for that reviewer`
          : unchecked ? "Reviewer signatures present; this browser can't check Ed25519" : `All ${rs.length} reviewer signatures valid, each from that reviewer's enrolled key`);
      }
      let cp = null;
      try { cp = await api(`/v1/streams/${n}/checkpoints/latest`); } catch { /* none yet */ }
      if (!cp) { line(null, "No checkpoint yet"); stat.textContent = "done"; return; }
      const size = cp.body.tree_size;
      const cpSig = await edVerify(keys[cp.key_id], await sha256(enc.encode(canonical(cp.body))), cp.signature);
      line(cpSig, `Checkpoint (size ${size}) signed by ledger key ${esc(cp.key_id)}`);
      const root = await merkleRoot(leaves.slice(0, size));
      line(hex(root) === cp.body.root_hash && recs[size - 1]?.entry_hash === cp.body.chain_head,
        `Merkle root recomputed here matches the signed checkpoint <span class="mono">${short(cp.body.root_hash, 16)}</span>`);
      const cos = cp.cosignatures || [];
      line(cos.length ? true : null, cos.length ? `Cosigned by ${cos.length} outside witness(es). Check their signatures with keys you trust via the CLI.` : "No outside witness cosignatures yet");
      stat.textContent = "done";
    } catch (e) { line(false, esc(e.message)); stat.textContent = "error"; }
  });
}

function bindRows() {
  document.querySelectorAll("tr.click").forEach((tr) => tr.addEventListener("click", (e) => {
    if (e.target.closest("a")) return;
    location.hash = tr.dataset.href;
  }));
}

// ---------- router ----------
// ---------- reviewer sign-off with a passkey (WebAuthn) ----------
const PK_ROLES = ["physician", "nurse", "pharmacist", "psychologist", "dentist"];
const credStore = () => JSON.parse(localStorage.getItem("vl_passkeys") || "{}");

async function viewSignoff(name) {
  const n = encodeURIComponent(name);
  crumbs([["Streams", "#/"], [name, `#/s/${n}`], ["Reviewer sign-off"]]);
  const supported = !!(window.PublicKeyCredential && navigator.credentials);
  const roleOpts = PK_ROLES.map((r) => `<option>${r}</option>`).join("");
  $app.innerHTML = `
  <h1>${esc(name)}</h1>${tabs(name, "signoff")}
  <div class="banner info"><span class="ic">ⓘ</span><div>A reviewer signs their decision with a <strong>passkey</strong> (Face ID, Windows Hello, a security key). The passkey signs a fingerprint of the exact decision, so anyone can later check that this reviewer approved these exact words, without trusting this server.</div></div>
  ${supported ? "" : `<div class="banner bad"><span class="ic">!</span><div>This browser does not support passkeys.</div></div>`}
  <div class="card">
    <h2>1. Enroll a reviewer's passkey</h2>
    <p class="hint">Done once per reviewer by credentialing staff. Needs an API key with the <span class="mono">reviewers:admin</span> scope.</p>
    <div class="form">
      <label>Reviewer ID <input type="text" id="en-id" placeholder="ph-301" maxlength="64"></label>
      <label>Role <select id="en-role">${roleOpts}</select></label>
      <label>NPI (optional) <input type="text" id="en-npi" maxlength="10" inputmode="numeric"></label>
    </div>
    <button id="enroll" type="button" ${supported ? "" : "disabled"}>Create passkey and enroll</button>
    <p class="hint" id="en-out"></p>
  </div>
  <div class="card">
    <h2>2. Sign a review decision</h2>
    <div class="form">
      <label>Case <input type="text" id="sg-case" placeholder="case-1001" maxlength="128"></label>
      <label>Reviewer ID <input type="text" id="sg-id" placeholder="ph-301" maxlength="64"></label>
      <label>Role <select id="sg-role">${roleOpts}</select></label>
      <label>Decision <select id="sg-out"><option>approve</option><option>deny</option><option>modify</option><option>pend</option></select></label>
      <label>Time reviewing (minutes) <input type="text" id="sg-min" value="5" inputmode="numeric" maxlength="4"></label>
    </div>
    <button id="prepare" type="button" ${supported ? "" : "disabled"}>Review what will be signed</button>
    <div id="sg-preview"></div>
    <p class="hint" id="sg-out-msg"></p>
  </div>`;

  const val = (id) => document.getElementById(id).value.trim();
  const say = (id, msg, bad) => { const el = document.getElementById(id); el.innerHTML = msg; el.className = bad ? "error" : "hint"; };

  document.getElementById("enroll").addEventListener("click", async (ev) => {
    const rid = val("en-id"), role = val("en-role"), npi = val("en-npi");
    if (!rid) return say("en-out", "Enter a reviewer ID.", true);
    ev.target.disabled = true;
    try {
      const cred = await navigator.credentials.create({ publicKey: {
        rp: { id: location.hostname, name: "Verdictlog" },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: rid, displayName: rid },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -8 }],
        authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
        attestation: "none", timeout: 120000 } });
      const spki = cred.response.getPublicKey && cred.response.getPublicKey();
      const alg = cred.response.getPublicKeyAlgorithm && cred.response.getPublicKeyAlgorithm();
      if (!spki || ![-7, -8].includes(alg)) throw new Error("this authenticator's key type is not supported (need ES256 or EdDSA)");
      const attrs = { webauthn_public_key: b64e(spki), webauthn_alg: String(alg),
        credential_id_sha256: hex(await sha256(new Uint8Array(cred.rawId))), rp_id: location.hostname,
        origin: location.origin, role, ...(npi ? { npi } : {}) };
      const event = { type: "reviewer.enrolled", subject: rid, occurred_at: new Date().toISOString(),
        actor: { type: "system", id: "console-credentialing" }, attrs };
      const r = await api(`/v1/streams/${n}/events`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(event) });
      const store = credStore(); store[rid] = b64e(cred.rawId); localStorage.setItem("vl_passkeys", JSON.stringify(store));
      say("en-out", `✓ Passkey enrolled for <strong>${esc(rid)}</strong> as record #${r.entry.seq}.`);
      document.getElementById("sg-id").value = rid; document.getElementById("sg-role").value = role;
    } catch (e) { say("en-out", esc(e.message || e), true); }
    ev.target.disabled = false;
  });

  document.getElementById("prepare").addEventListener("click", async (ev) => {
    const subject = val("sg-case"), rid = val("sg-id"), mins = parseInt(val("sg-min"), 10);
    if (!subject || !rid || !(mins >= 0)) return say("sg-out-msg", "Enter the case, reviewer ID and minutes.", true);
    const draft = { type: "decision.reviewed", subject, outcome: val("sg-out"), duration_ms: mins * 60000,
      occurred_at: new Date().toISOString(), actor: { type: "human", id: rid, role: val("sg-role") } };
    try {
      const prep = await api(`/v1/streams/${n}/events/prepare`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(draft) });
      // Don't trust the server's challenge: recompute it from the exact event shown to the reviewer.
      const challenge = await reviewChallenge(prep.event);
      if (challenge !== prep.challenge) throw new Error("server challenge does not match the decision; not signing");
      document.getElementById("sg-preview").innerHTML = `<p class="hint">You are signing exactly this decision:</p>
        <pre class="mono json">${esc(JSON.stringify(prep.event, null, 2))}</pre>
        <button id="sign" type="button">Sign with passkey</button>`;
      say("sg-out-msg", "");
      document.getElementById("sign").addEventListener("click", async (e2) => {
        e2.target.disabled = true;
        try {
          const known = credStore()[rid];
          const a = await navigator.credentials.get({ publicKey: { challenge: b64d(challenge), rpId: location.hostname,
            allowCredentials: known ? [{ type: "public-key", id: b64d(known) }] : [], userVerification: "required", timeout: 120000 } });
          const credHash = hex(await sha256(new Uint8Array(a.rawId)));
          const recs = await allRecords(name);
          const enr = recs.map((r) => r.entry.event).filter((x) => x.type === "reviewer.enrolled" && x.subject === rid && x.attrs?.credential_id_sha256 === credHash).pop();
          if (!enr) throw new Error(`this passkey is not enrolled for ${rid}`);
          const signed = { ...prep.event, attestation: { alg: "webauthn", public_key: enr.attrs.webauthn_public_key,
            credential_id: b64e(a.rawId), authenticator_data: b64e(a.response.authenticatorData),
            client_data_json: b64e(a.response.clientDataJSON), signature: b64e(a.response.signature) } };
          const r = await api(`/v1/streams/${n}/events`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(signed) });
          state.reports[name] = null; delete state.records[name];
          say("sg-out-msg", `✓ Signed and recorded as <a href="#/s/${n}/r/${r.entry.seq}">record #${r.entry.seq}</a>. <a href="#/s/${n}/subject/${encodeURIComponent(subject)}">Open the case</a>.`);
        } catch (e) { say("sg-out-msg", esc(e.message || e), true); e2.target.disabled = false; }
      });
    } catch (e) { say("sg-out-msg", esc(e.message || e), true); }
  });
}

async function route() {
  if (!state.key) return viewConnect();
  $signout.classList.remove("hidden");
  const [path, qs] = (location.hash.slice(1) || "/").split("?");
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  const query = new URLSearchParams(qs || "");
  try {
    if (parts[0] !== "s" || !parts[1]) return await viewStreams();
    const name = parts[1];
    if (parts[2] === "records") return await viewRecords(name, query);
    if (parts[2] === "verify") return await viewVerify(name);
    if (parts[2] === "signoff") return await viewSignoff(name);
    if (parts[2] === "subject" && parts[3]) return await viewSubject(name, parts[3]);
    if (parts[2] === "r" && parts[3]) return await viewRecord(name, parseInt(parts[3], 10));
    return await viewOverview(name);
  } catch (e) {
    if (state.key) $app.innerHTML = `<div class="card"><p class="error">${esc(e.message)}</p><a href="#/">Back to streams</a></div>`;
  }
}
window.addEventListener("hashchange", route);
route();
