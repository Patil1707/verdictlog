/* Verdictlog console. Plain JS, no build step. Checks come from verify-core.js.
 * The API key stays in this tab's sessionStorage and is sent only to this server.
 * The Verify tab re-checks every record in the browser. It is a quick check for the team:
 * this page's code comes from the ledger it checks, so a compromised server could serve a
 * page that lies. Independent checks use the standalone page (`verdictlog verify-page`)
 * or the command-line verifier, with pinned keys. */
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
const fmtTime = (s) => (typeof s === "string" && s ? esc(s.replace("T", " ").slice(0, 19)) + " UTC" : "");
const mins = (ms) => (ms == null ? "—" : ms < 60000 ? Math.round(ms / 1000) + " s" : (ms / 60000).toFixed(1) + " min");
const short = (h, n = 12) => (h ? h.slice(0, n) + "…" : "—");
const outcomePill = (o) => !o ? "" : `<span class="pill ${o === "deny" || o === "partial" ? "bad" : o === "approve" ? "good" : "muted"}">${esc(o)}</span>`;
const sevPill = (s) => `<span class="pill ${s === "high" ? "bad" : s === "medium" ? "warn" : "muted"}">${esc(s)}</span>`;

// The server's reason for a refusal: a sentence, or a list of field problems (FastAPI validation errors).
function problemText(detail) {
  if (typeof detail === "string") return detail;
  if (!Array.isArray(detail)) return "";
  return detail.map((d) => {
    const field = (d.loc || []).filter((x) => x !== "body").join(".");
    const msg = String(d.msg || "").replace(/^Value error, /, "");
    return field ? `${field}: ${msg}` : msg;
  }).join("; ");
}

const ID_RE = /^[A-Za-z0-9._:\/@-]{1,128}$/;
const ID_HINT = "letters, numbers and . _ : / @ - only, no spaces (for example dr-lee)";

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { Authorization: `Bearer ${state.key}`, ...(opts.headers || {}) } });
  if (r.status === 401) { signOut(); throw new Error("API key rejected"); }
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(problemText(body.detail) || `HTTP ${r.status}`);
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

// Ledger public keys. Pinned keys (kept in this browser) are used if present, extended only through the
// ledger's signed key changes; otherwise the server's, which only proves the server is consistent with itself.
const PIN_STORE = "vl_pinned_keys";
const pinnedKeys = () => { try { return JSON.parse(localStorage.getItem(PIN_STORE) || "{}"); } catch { return {}; } };
async function ledgerKeys() {
  const doc = await api("/v1/keys");
  const served = Object.fromEntries(doc.keys.map((k) => [k.key_id, k.public_key]));
  const pinned = pinnedKeys();
  if (Object.keys(pinned).length) {
    const swapped = Object.keys(pinned).filter((k) => k in served && served[k] !== pinned[k]);
    const { keys, problems } = await followRotations(pinned, [...(doc.rotations || []), ...(doc.org_rotations || [])]);
    const added = Object.keys(keys).filter((k) => !(k in pinned));
    if (added.length && !swapped.length && !problems.length) localStorage.setItem(PIN_STORE, JSON.stringify(keys));
    const unvouched = Object.keys(served).filter((k) => !(k in keys));
    return { keys: swapped.length ? {} : keys, pinned: true, served, swapped, added, unvouched, problems };
  }
  return { keys: served, pinned: false, served, swapped: [], added: [], unvouched: [], problems: [] };
}
function keyLine(line, k) {
  if (k.pinned) {
    if (k.swapped.length) {
      line(false, `<strong>Key swapped.</strong> The server's key(s) <span class="mono">${k.swapped.map(esc).join(", ")}</span> are not the ones pinned in this browser`);
      return;
    }
    for (const p of k.problems) line(false, esc(p));
    line(k.unvouched.length ? null : true, `Using ${Object.keys(k.keys).length} ledger key(s) pinned in this browser` +
      (k.added.length ? `, including ${k.added.length} new key(s) accepted through the ledger's signed key change` : "") +
      (k.unvouched.length ? `; the server also offers key(s) nothing pinned vouches for: <span class="mono">${k.unvouched.map(esc).join(", ")}</span>. Anything they signed fails below` : ""));
  } else {
    line(null, `Using ${Object.keys(k.keys).length} ledger key(s) fetched from this server, not pinned. This shows the server is consistent with itself; <button class="ghost" type="button" id="pin">Pin these keys</button> to detect a server that later swaps them`);
    const b = document.getElementById("pin");
    if (b) b.addEventListener("click", () => { localStorage.setItem(PIN_STORE, JSON.stringify(k.served)); b.replaceWith("pinned ✓"); });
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
  const [stream, rep, integ] = await Promise.all([api(`/v1/streams/${encodeURIComponent(name)}`), report(name, true),
    api("/v1/integrity").catch(() => null)]);
  const r = rep.body.report, cp = r.checkpoint;
  const self = integ?.streams?.find((x) => x.stream === name);
  const selfLine = !integ ? "" : self ? (self.status === "ok"
      ? ` The server also re-checks itself${integ.self_check_interval_seconds ? ` every ${integ.self_check_interval_seconds} s` : ""}: last passed ${fmtTime(self.checked_at)}.`
      : "") : " The server's self-check hasn't run on this log yet.";
  const cos = cp?.cosignatures || [];
  const n = encodeURIComponent(name);
  $app.innerHTML = `
  <h1>${esc(name)}</h1>
  <p class="sub"><span class="pill info">${esc(stream.profile)}</span> &nbsp;${stream.size} records · head <span class="mono">${short(stream.head_hash, 16)}</span></p>
  ${tabs(name, "overview")}
  ${r.verified
    ? `<div class="banner good"><span class="ic">✓</span><div><strong>Server check passed for all ${r.records_verified} records.</strong>${selfLine} Don't take the server's word for it: <a href="#/s/${n}/verify">re-check in this browser</a>, and for an independent check use the standalone verify page or the command-line verifier.</div></div>`
    : `<div class="banner bad"><span class="ic">✗</span><div><strong>Integrity failure:</strong> ${esc(r.error)}. Records after #${r.records_verified} cannot be trusted.</div></div>`}
  ${self && self.status === "failed" ? `<div class="banner bad"><span class="ic">!</span><div><strong>Self-check alarm</strong> (${fmtTime(self.checked_at)}): ${esc(self.error)}</div></div>` : ""}
  ${integ && integ.append_only_guard === false ? `<div class="banner warn"><span class="ic">!</span><div><strong>The database's append-only guard is missing.</strong> Changes to sealed records are still detected, but the database no longer refuses them. Run <span class="mono">verdictlog db upgrade</span>.</div></div>` : ""}
  ${r.external_reviews ? `<div class="banner info"><span class="ic">⚖</span><div><strong>${r.external_overturned} of ${r.external_reviews} decisions (${Math.round(100 * r.external_overturned / r.external_reviews)}%) were overturned on outside review</strong>, such as an appeal or independent medical review. The original decision was found wrong, which is why proof of who decided, and how carefully, matters.</div></div>` : ""}
  <div class="grid">
    <div class="tile"><div class="v">${r.subjects}</div><div class="l">cases (subjects)</div></div>
    <div class="tile"><div class="v">${r.finalized}</div><div class="l">final decisions</div></div>
    <div class="tile"><div class="v">${r.adverse}</div><div class="l">denials / partial (${r.adverse_ai_involved} AI-involved)</div></div>
    <div class="tile"><div class="v">${r.human_overrides_of_ai}</div><div class="l">humans overrode the AI</div></div>
    <div class="tile"><div class="v">${mins(r.median_review_ms)}</div><div class="l">median human review (as claimed)</div></div>
    ${r.reviews_timed_by_ledger ? `<div class="tile"><div class="v">${mins(r.median_ledger_review_ms)}</div><div class="l">median review timed by the ledger's clock (${r.reviews_timed_by_ledger})</div></div>` : ""}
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
      ${r.model_digests && Object.keys(r.model_digests).length ? `<h2 style="margin-top:20px">Model weights <span class="hint">· ${r.ai_proposals_with_model_digest} cases with a digest</span></h2>
        <table>${Object.entries(r.model_digests).flatMap(([v, ds]) => Object.entries(ds).map(([d, c]) => `<tr><td class="mono">${esc(v)}</td><td class="mono" title="${esc(d)}">${esc(d.slice(7, 23))}…</td><td>${c} cases</td></tr>`)).join("")}</table>` : ""}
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
  if (a.type === "ai") return `AI · ${esc(a.model)} ${esc(a.model_version)}${a.model_digest
    ? ` <span class="mono hint" title="weights ${esc(a.model_digest)}">${esc(a.model_digest.slice(7, 19))}</span>` : ""}`;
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
  const label = (e) => e.type === "action.executed" && (e.outcome === "overturned" || e.outcome === "upheld") ? "outside review"
    : ({ "review.evidence_viewed": "opened evidence", "action.executed": "action done", "action.requested": "action requested",
         "reviewer.enrolled": "reviewer enrolled", "credential.verified": "credential checked" }[e.type] || e.type.replace("decision.", ""));
  // When the step happened (occurred_at); when Verdictlog received it shows on hover, and in the text if it came
  // over 48 hours late (the late_record rule's limit).
  const when = (r) => {
    const e = r.entry.event, lag = e.occurred_at ? Date.parse(r.entry.received_at) - Date.parse(e.occurred_at) : 0;
    return `<span title="recorded ${fmtTime(r.entry.received_at)}">${fmtTime(e.occurred_at || r.entry.received_at)}</span>` +
      (lag > 48 * 3600000 ? ` · <span class="pill bad">recorded late: ${fmtTime(r.entry.received_at)}</span>` : "");
  };
  const ai = events.map((r) => r.entry.event).find((e) => e.type === "decision.proposed" && e.actor.type === "ai");
  const lastReview = events.map((r) => r.entry.event).filter((e) => e.type === "decision.reviewed").pop();
  const overrode = ai && lastReview && ai.outcome !== lastReview.outcome;
  const DETAIL = { diagnosis: "Diagnosis", diagnosis_detail: "Diagnosis detail", treatment: "Treatment",
    treatment_detail: "Treatment detail", case_type: "Case type", review_type: "Review type", jurisdiction: "State",
    report_year: "Year", source: "Source", source_ref: "Source reference" };
  const details = Object.entries((ai || events[0]?.entry.event || {}).attrs || {})
    .filter(([, v]) => typeof v === "string" || typeof v === "number")
    .sort(([a], [b]) => { const o = Object.keys(DETAIL), i = (k) => (o.includes(k) ? o.indexOf(k) : o.length); return i(a) - i(b); });
  // Review time on the ledger's own clock: from receiving this reviewer's first evidence view to receiving the
  // review, when both were sent live (within 2 minutes of the time they give). Same rule as the server's report.
  const live = (r) => !r.entry.event.occurred_at || Math.abs(Date.parse(r.entry.received_at) - Date.parse(r.entry.event.occurred_at)) <= 120000;
  const ledgerMs = (r) => {
    const v = events.find((x) => x.entry.seq < r.entry.seq && x.entry.event.type === "review.evidence_viewed" && x.entry.event.actor.id === r.entry.event.actor.id);
    return v && live(v) && live(r) ? Math.max(0, Date.parse(r.entry.received_at) - Date.parse(v.entry.received_at)) : null;
  };
  const timedText = (r) => {
    const e = r.entry.event;
    if (e.type !== "decision.reviewed") return "";
    const m = ledgerMs(r);
    if (m === null) return "";
    const bad = e.duration_ms != null && e.duration_ms > m + 60000;
    return ` · <span class="pill ${bad ? "bad" : "good"}">ledger timed ${mins(m)}</span>${bad ? ` <span class="pill bad">claimed time not supported</span>` : ""}`;
  };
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
  <p class="sub">${events.length} records · ${flags.length ? flags.map((f) => `${sevPill(f.severity)} ${esc(f.title)}`).join(" &nbsp;") : `<span class="pill good">no findings</span>`}${overrode ? ` &nbsp;<span class="pill info">human overrode the AI</span>` : ""}</p>
  ${details.length ? `<div class="card"><h2>Case details</h2><dl class="kv">${details.map(([k, v]) => `<dt>${esc(DETAIL[k] || k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl></div>` : ""}
  <div class="card"><h2>What happened, in order</h2>
  <ul class="timeline">${events.map((r) => { const e = r.entry.event; return `<li>
    <span class="dot ${esc(e.actor.type)}"></span>
    <div class="when">#${r.entry.seq} · ${when(r)}</div>
    <div><strong>${esc(label(e))}</strong> ${e.type === "review.evidence_viewed" ? "" : outcomePill(e.outcome)} by ${actorText(e.actor)}
      ${e.type === "review.evidence_viewed" ? ` · ${Object.keys(e.evidence || {}).map(esc).join(", ")}${e.duration_ms != null ? ` for ${mins(e.duration_ms)}` : ""}`
        : e.duration_ms != null ? ` · reviewed for ${mins(e.duration_ms)}` : ""}${timedText(r)}${e.confidence ? ` · confidence ${esc(e.confidence)}` : ""}${sigText(r)}${overrode && e === lastReview ? ` · <span class="pill info">overrode the AI's ${esc(ai.outcome)}</span>` : ""}</div>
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
      const k = await ledgerKeys(), keys = k.keys;
      keyLine(line, k);
      const bytes = enc.encode(canonical(r.entry));
      const h = await sha256(bytes);
      line(hex(h) === r.entry_hash, "Content matches its hash (recomputed here)");
      const sig = await edVerify(keys[r.key_id], h, r.signature);
      line(sig, sig === null ? "Signature: this browser can't check Ed25519; use <span class='mono'>verdictlog verify</span>" : "Signed by ledger key " + esc(r.key_id));
      const leaf = await leafHash(bytes);
      const p = await api(`/v1/streams/${n}/proofs/inclusion?seq=${seq}`);
      const pb = p.checkpoint.body;
      const cpOk = pb.kind === "checkpoint" && pb.org === r.entry.org && pb.stream === r.entry.stream && pb.key_id === p.checkpoint.key_id
        ? await edVerify(keys[p.checkpoint.key_id], await sha256(enc.encode(canonical(pb))), p.checkpoint.signature) : false;
      line(cpOk, `Checkpoint at size ${esc(pb.tree_size)} for ${esc(pb.org)}/${esc(pb.stream)} is signed by the ledger`);
      const inc = await verifyInclusion(seq - 1, pb.tree_size, leaf, p.proof.map(unhex), unhex(pb.root_hash));
      line(inc, `Included in that checkpoint (Merkle proof, ${p.proof.length} hashes)`);
      const cos = p.checkpoint.cosignatures || [];
      line(null, cos.length ? `${cos.length} outside witness cosignature(s) attached (${cos.map((c) => esc(c.key_id)).join(", ")}); not checked here. Check them with witness keys you trust: <span class="mono">verdictlog verify --witness-keys …</span>` : "No outside witness cosignature on this checkpoint");
    } catch (e) { line(false, esc(e.message)); }
  });
}

async function viewVerify(name) {
  const n = encodeURIComponent(name);
  crumbs([["Streams", "#/"], [name, `#/s/${n}`], ["Verify"]]);
  $app.innerHTML = `
  <h1>${esc(name)}</h1>${tabs(name, "verify")}
  <div class="banner info"><span class="ic">ⓘ</span><div>A <strong>quick check for your team</strong>: it re-checks every record in this browser (hashes, chain links, signatures, reviewer signatures and the Merkle root of the latest signed checkpoint). Pin the keys to catch a server that later swaps them.<br><strong>It is not an independent audit:</strong> this page's code comes from the same server it checks, so a compromised server could serve a page that lies. Auditors should use the standalone verify page (<span class="mono">verdictlog verify-page</span>, opened from their own computer) or the command-line verifier, with pinned keys and the outside witness.</div></div>
  <div class="card">
    <div class="row"><button id="run" type="button">Verify in this browser</button><span class="hint" id="stat"></span></div>
    <div class="progress"><div id="bar"></div></div>
    <ul class="checks" id="res"></ul>
    <p class="hint" style="margin-top:14px">For audits, pin the keys once, confirmed by the witness, then verify with them:<br>
    <span class="mono">verdictlog pin-keys --base ${esc(location.origin)} --out ledger-keys.json --witness &lt;witness URL&gt;</span><br>
    <span class="mono">verdictlog verify --base ${esc(location.origin)} --stream ${esc(name)} --api-key … --keys ledger-keys.json --witness &lt;witness URL&gt; --min-cosignatures 1</span></p>
  </div>`;
  document.getElementById("run").addEventListener("click", async (ev) => {
    ev.target.disabled = true;
    const res = document.getElementById("res"), stat = document.getElementById("stat"), bar = document.getElementById("bar");
    res.innerHTML = "";
    const line = (ok, text) => res.insertAdjacentHTML("beforeend", `<li><span class="st ${ok === true ? "ok" : ok === false ? "no" : "wait"}">${ok === true ? "✓" : ok === false ? "✗" : "–"}</span><span>${text}</span></li>`);
    try {
      const k = await ledgerKeys(), keys = k.keys;
      keyLine(line, k);
      const recs = await allRecords(name, (c) => (stat.textContent = `downloaded ${c} records…`));
      state.records[name] = recs;
      if (!recs.length) { line(false, "The stream has no records"); stat.textContent = "failed"; return; }
      const org = recs[0].entry.org;
      const { bad, sigUnchecked, leaves } = await checkRecords(recs, keys, org, name, async (i, n) => {
        bar.style.width = `${Math.round((100 * i) / n)}%`; stat.textContent = `checked ${i} of ${n}`;
        await new Promise((ok) => setTimeout(ok));
      });
      bar.style.width = "100%";
      if (bad) { line(false, `<strong>Tampering detected.</strong> ${esc(bad)}`); stat.textContent = "failed"; return; }
      line(true, `All ${recs.length} records of ${esc(org)}/${esc(name)}: content hashes and chain links intact`);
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
      const b = cp.body, c = await checkCheckpoint(cp, keys, recs, leaves, org, name);
      line(c.sigOk, c.forUs ? `Checkpoint (size ${b.tree_size}) signed by ledger key ${esc(cp.key_id)}` : "Checkpoint is not a signed checkpoint of this stream");
      line(c.rootOk, `Merkle root recomputed here matches the signed checkpoint <span class="mono">${short(esc(b.root_hash), 16)}</span>`);
      const cos = cp.cosignatures || [];
      line(null, cos.length ? `${cos.length} outside witness cosignature(s) attached; not checked here. The standalone verify page and the command-line verifier check them against the witness` : "No outside witness cosignatures yet");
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
  <div class="banner info"><span class="ic">ⓘ</span><div>A reviewer signs their decision with a <strong>passkey</strong> (Face ID, Windows Hello, a security key). The passkey signs a fingerprint of the exact decision, so anyone can later check, with the verifier, that this reviewer approved these exact words. The server can't make or change that signature.</div></div>
  ${supported ? "" : `<div class="banner bad"><span class="ic">!</span><div>This browser does not support passkeys.</div></div>`}
  <div class="card">
    <h2>1. Enroll a reviewer's passkey</h2>
    <p class="hint">Done once per reviewer by credentialing staff. Needs an API key with the <span class="mono">reviewers:admin</span> scope.</p>
    <div class="form">
      <label>Reviewer ID <input type="text" id="en-id" placeholder="dr-lee" maxlength="64" autocomplete="off"><span class="hint">A short code for this person: no spaces</span></label>
      <label>Role <select id="en-role">${roleOpts}</select></label>
      <label>NPI (optional) <input type="text" id="en-npi" maxlength="10" inputmode="numeric"></label>
    </div>
    <button id="enroll" type="button" ${supported ? "" : "disabled"}>Create passkey and enroll</button>
    <p class="hint" id="en-out"></p>
  </div>
  <div class="card">
    <h2>2. Review a case and sign the decision</h2>
    <p class="hint">Opening the case is recorded as it happens. From then on the ledger times the review on its own clock, so nobody can type in a longer review than really took place.</p>
    <div class="form">
      <label>Case <input type="text" id="sg-case" placeholder="case-1001" maxlength="128"></label>
      <label>Reviewer ID <input type="text" id="sg-id" placeholder="ph-301" maxlength="64"></label>
      <label>Role <select id="sg-role">${roleOpts}</select></label>
    </div>
    <button id="open-case" type="button" ${supported ? "" : "disabled"}>Open the case and start the review</button>
    <div id="sg-case-view"></div>
    <div id="sg-preview"></div>
    <p class="hint" id="sg-out-msg"></p>
  </div>`;

  const val = (id) => document.getElementById(id).value.trim();
  const say = (id, msg, bad) => { const el = document.getElementById(id); el.innerHTML = msg; el.className = bad ? "error" : "hint"; };

  document.getElementById("enroll").addEventListener("click", async (ev) => {
    const rid = val("en-id"), role = val("en-role"), npi = val("en-npi");
    if (!rid) return say("en-out", "Enter a reviewer ID.", true);
    if (!ID_RE.test(rid)) return say("en-out", `Reviewer ID: use ${ID_HINT}.`, true);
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

  document.getElementById("open-case").addEventListener("click", async (ev) => {
    const subject = val("sg-case"), rid = val("sg-id"), role = val("sg-role");
    if (!subject || !rid) return say("sg-out-msg", "Enter the case and reviewer ID.", true);
    if (!ID_RE.test(subject) || !ID_RE.test(rid)) return say("sg-out-msg", `Case and reviewer ID: use ${ID_HINT}.`, true);
    ev.target.disabled = true;
    try {
      const recs = await allRecords(name);
      const caseRecs = recs.filter((r) => r.entry.event.subject === subject);
      if (!caseRecs.length) throw new Error(`there is no case ${subject} in this log`);
      const aiRec = caseRecs.find((r) => r.entry.event.type === "decision.proposed" && r.entry.event.actor.type === "ai") || caseRecs[0];
      const ai = aiRec.entry.event;
      // Record that the reviewer opened the case: what they opened is the AI recommendation record, by its hash.
      const opened = await api(`/v1/streams/${n}/events`, { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ type: "review.evidence_viewed", subject, occurred_at: new Date().toISOString(),
          actor: { type: "human", id: rid, role }, evidence: { ai_recommendation: aiRec.entry_hash } }) });
      delete state.records[name]; state.reports[name] = null;
      const startedAt = Date.now();
      const details = Object.entries(ai.attrs || {}).filter(([, v]) => typeof v === "string" || typeof v === "number").slice(0, 8);
      document.getElementById("sg-case-view").innerHTML = `<div class="banner info"><span class="ic">⏱</span><div>Case opened and recorded as <a href="#/s/${n}/r/${opened.entry.seq}">record #${opened.entry.seq}</a>. Reviewing for <strong id="sg-timer">0:00</strong></div></div>
        <dl class="kv"><dt>AI recommends</dt><dd>${outcomePill(ai.outcome)}${ai.confidence ? ` · confidence ${esc(ai.confidence)}` : ""}${ai.reasons?.length ? ` · ${ai.reasons.map(esc).join(", ")}` : ""}</dd>
        ${details.map(([k, v]) => `<dt>${esc(k.replace(/_/g, " "))}</dt><dd>${esc(v)}</dd>`).join("")}</dl>
        <div class="form"><label>Your decision <select id="sg-out"><option>deny</option><option>approve</option><option>partial</option><option>pend</option></select></label></div>
        <button id="prepare" type="button">Review what will be signed</button>`;
      const tick = setInterval(() => {
        const el = document.getElementById("sg-timer");
        if (!el) return clearInterval(tick);
        const sec = Math.floor((Date.now() - startedAt) / 1000);
        el.textContent = `${Math.floor(sec / 60)}:${String(sec % 60).padStart(2, "0")}`;
      }, 1000);
      say("sg-out-msg", "");
      document.getElementById("prepare").addEventListener("click", () =>
        prepareAndSign(subject, rid, role, val("sg-out"), Date.now() - startedAt));
    } catch (e) { say("sg-out-msg", esc(e.message || e), true); }
    ev.target.disabled = false;
  });

  async function prepareAndSign(subject, rid, role, outcome, durationMs) {
    const draft = { type: "decision.reviewed", subject, outcome, duration_ms: Math.round(durationMs),
      occurred_at: new Date().toISOString(), actor: { type: "human", id: rid, role } };
    try {
      const prep = await api(`/v1/streams/${n}/events/prepare`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(draft) });
      // Don't trust the server's challenge: recompute it from the exact event shown to the reviewer.
      if (prep.stream !== name || !prep.org) throw new Error("server prepared the decision for a different log; not signing");
      const challenge = await reviewChallenge(prep.event, prep.org, prep.stream);
      if (challenge !== prep.challenge) throw new Error("server challenge does not match the decision; not signing");
      document.getElementById("sg-preview").innerHTML = `<p class="hint">You are signing exactly this decision, for the log <span class="mono">${esc(prep.org)}/${esc(prep.stream)}</span> only:</p>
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
          document.getElementById("sg-case-view").innerHTML = "";
          say("sg-out-msg", `✓ Signed and recorded as <a href="#/s/${n}/r/${r.entry.seq}">record #${r.entry.seq}</a>, with a review time of ${mins(draft.duration_ms)} that the ledger timed for itself. <a href="#/s/${n}/subject/${encodeURIComponent(subject)}">Open the case</a>.`);
        } catch (e) { say("sg-out-msg", esc(e.message || e), true); e2.target.disabled = false; }
      });
    } catch (e) { say("sg-out-msg", esc(e.message || e), true); }
  }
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
