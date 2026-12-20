/* Standalone verify page. Runs from a file on the auditor's own computer, so none of its code
 * comes from the ledger it checks. It fetches only data (records, keys, checkpoints) from the
 * ledger and the outside witness, and runs the same checks as verdictlog/console/verify-core.js. */
"use strict";

const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const short = (h, n = 16) => (h ? esc(String(h).slice(0, n)) + "…" : "—");
const trimUrl = (u) => u.trim().replace(/\/+$/, "");
const parseKeys = (text, what) => {
  if (!text.trim()) return null;
  let v;
  try { v = JSON.parse(text); } catch { throw new Error(`${what} is not valid JSON`); }
  if (!v || typeof v !== "object" || Array.isArray(v) || !Object.values(v).every((x) => typeof x === "string" && /^[0-9a-f]{64}$/.test(x)))
    throw new Error(`${what} must look like {"key_id": "64 hex characters", ...}`);
  return v;
};

async function getJSON(url, key) {
  let r;
  try { r = await fetch(url, { headers: key ? { Authorization: `Bearer ${key}` } : {} }); }
  catch { throw new Error(`could not reach ${url} (is it running, and does it allow this page? See VL_CORS_ORIGINS)`); }
  if (!r.ok) throw new Error(`${url} answered HTTP ${r.status}`);
  return r.json();
}
async function validKeys(doc) {
  const out = {};
  for (const k of (doc && doc.keys) || []) {
    if (k && typeof k.public_key === "string" && /^[0-9a-f]{64}$/.test(k.public_key) && k.key_id === (await keyIdOf(k.public_key))) out[k.key_id] = k.public_key;
  }
  return out;
}

function loadFileInto(inputId, areaId) {
  $(inputId).addEventListener("change", async (e) => {
    const f = e.target.files[0];
    if (f) $(areaId).value = await f.text();
  });
}
loadFileInto("ledgerKeysFile", "ledgerKeys");
loadFileInto("witnessKeysFile", "witnessKeys");

function download(name, obj) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" }));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

$("form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const btn = $("run"), res = $("res"), verdict = $("verdict"), bar = $("bar"), stat = $("stat"), saves = $("saves");
  btn.disabled = true; res.innerHTML = ""; verdict.className = "verdict hidden"; saves.innerHTML = ""; bar.style.width = "0";
  let failed = false;
  const line = (ok, html) => {
    if (ok === false) failed = true;
    res.insertAdjacentHTML("beforeend", `<li><span class="st ${ok === true ? "ok" : ok === false ? "no" : "wait"}">${ok === true ? "✓" : ok === false ? "✗" : "–"}</span><span>${html}</span></li>`);
  };
  const finish = (msg) => {
    verdict.className = `verdict ${failed ? "bad" : "good"}`;
    verdict.innerHTML = failed ? `<strong>FAILED.</strong> ${esc(msg || "See the checks marked ✗ below.")}` : `<strong>PASSED.</strong> Every check below was done by this page, on this computer.`;
    stat.textContent = failed ? "failed" : "done"; btn.disabled = false;
  };
  try {
    const base = trimUrl($("base").value), stream = $("stream").value.trim(), apiKey = $("apikey").value.trim();
    const witnesses = $("witness").value.split(/\s+/).map(trimUrl).filter(Boolean);
    const minCos = Number($("mincos").value || 0);
    const pinnedLedger = parseKeys($("ledgerKeys").value, "Ledger keys");
    const pinnedWitness = parseKeys($("witnessKeys").value, "Witness keys");

    // Keys: pinned (extended only by signed key changes), else confirmed by the witness, else the server's word.
    stat.textContent = "fetching keys…";
    const kdoc = await getJSON(`${base}/v1/keys`, apiKey), served = await validKeys(kdoc);
    const wdocs = {}, wtrust = {};
    for (const w of witnesses) {
      wdocs[w] = await getJSON(`${w}/v1/keys`);
      const t = wdocs[w].trusted_log_public_keys;
      wtrust[w] = t && typeof t === "object" ? t : null;
    }
    let keys;
    if (pinnedLedger) {
      const swapped = Object.keys(pinnedLedger).filter((k) => k in served && served[k] !== pinnedLedger[k]);
      if (swapped.length) { line(false, `<strong>Key swapped.</strong> The ledger now serves different key(s) for ${swapped.map(esc).join(", ")} than you pinned`); return finish("The ledger's key was swapped."); }
      const r = await followRotations(pinnedLedger, [...(kdoc.rotations || []), ...(kdoc.org_rotations || [])]);
      for (const p of r.problems) line(false, esc(p));
      keys = r.keys;
      const added = Object.keys(keys).length - Object.keys(pinnedLedger).length;
      line(true, `Using ${Object.keys(pinnedLedger).length} pinned ledger key(s)` + (added ? `, plus ${added} accepted through the ledger's signed key change` : ""));
    } else if (Object.values(wtrust).some(Boolean)) {
      keys = Object.fromEntries(Object.entries(served).filter(([k, v]) => Object.values(wtrust).every((t) => !t || t[k] === v)));
      line(true, `Using ${Object.keys(keys).length} ledger key(s) confirmed by the witness, not just the ledger's word`);
    } else {
      keys = served;
      line(null, `Using ${Object.keys(keys).length} ledger key(s) as the ledger serves them, not pinned or confirmed by a witness: this only shows the ledger is consistent with itself`);
    }
    const unvouched = Object.keys(served).filter((k) => !(k in keys));
    if (unvouched.length) line(null, `The ledger also offers key(s) nothing you trust vouches for: <span class="mono">${unvouched.map(esc).join(", ")}</span>. Anything they signed fails below`);

    let wkeys = {};
    if (witnesses.length) {
      if (pinnedWitness) {
        wkeys = { ...pinnedWitness };
        for (const w of witnesses) Object.assign(wkeys, (await followRotations(pinnedWitness, wdocs[w].rotations || [])).keys);
        line(true, `Using ${Object.keys(pinnedWitness).length} pinned witness key(s)`);
      } else {
        for (const w of witnesses) Object.assign(wkeys, await validKeys(wdocs[w]));
        line(null, `Using witness key(s) as each witness serves them; pin them for a stronger check`);
      }
    }

    // Records
    let recs = [], after = 0;
    for (;;) {
      const page = await getJSON(`${base}/v1/streams/${encodeURIComponent(stream)}/records?after=${after}&limit=5000`, apiKey);
      recs = recs.concat(page.records || []);
      stat.textContent = `downloaded ${recs.length} records…`;
      if (!page.next_after) break;
      if (!Number.isInteger(page.next_after) || page.next_after <= after) throw new Error("the ledger's paging did not move forward");
      after = page.next_after;
    }
    if (!recs.length) { line(false, "The stream has no records"); return finish(); }
    const org = recs[0].entry.org;
    const { bad, sigUnchecked, leaves } = await checkRecords(recs, keys, org, stream, async (i, n) => {
      bar.style.width = `${Math.round((100 * i) / n)}%`; stat.textContent = `checked ${i} of ${n}`;
      await new Promise((ok) => setTimeout(ok));
    });
    bar.style.width = "100%";
    if (bad) { line(false, `<strong>Tampering detected.</strong> ${esc(bad)}`); return finish("Records were altered or signed with a key you don't trust."); }
    line(sigUnchecked ? null : true, sigUnchecked ? "This browser can't check Ed25519 signatures; use the command-line verifier"
      : `All ${recs.length} records of ${esc(org)}/${esc(stream)}: content hashes, chain links and ledger signatures valid`);
    const rs = Object.values(await reviewSigStatus(recs));
    if (rs.length) {
      const badSigs = rs.filter((x) => x === false).length, unchecked = rs.filter((x) => x === null).length;
      line(badSigs ? false : unchecked ? null : true, badSigs ? `${badSigs} reviewer signature(s) invalid or from a key not enrolled for that reviewer`
        : unchecked ? "Reviewer signatures present; this browser can't check Ed25519" : `All ${rs.length} reviewer signatures valid, each from that reviewer's enrolled key`);
    }

    // Checkpoint and witness
    let cp = null;
    try { cp = await getJSON(`${base}/v1/streams/${encodeURIComponent(stream)}/checkpoints/latest`, apiKey); } catch { /* none yet */ }
    if (!cp) { line(minCos ? false : null, "No signed checkpoint yet"); return finish(); }
    const c = await checkCheckpoint(cp, keys, recs, leaves, org, stream);
    line(c.sigOk, c.forUs ? `Checkpoint (size ${cp.body.tree_size}) signed by ledger key ${esc(cp.key_id)}` : "The checkpoint is not a signed checkpoint of this stream");
    line(c.rootOk, `Merkle root recomputed here matches the signed checkpoint <span class="mono">${short(cp.body.root_hash)}</span>`);
    if (witnesses.length || minCos) {
      const n = await countCosignatures(cp, wkeys);
      line(n >= minCos, `${n} valid witness cosignature(s) (required ${minCos}; ${(cp.cosignatures || []).length} attached)`);
    }
    const used = [...new Set(recs.map((r) => r.key_id).concat([cp.key_id]))];
    const origin = `${cp.body.log_origin || ""}/${org}/${stream}`;
    for (const w of witnesses) {
      const t = wtrust[w];
      if (!t) line(null, `Witness ${esc(w)} does not say which ledger keys it trusts`);
      else {
        const notTrusted = used.filter((k) => t[k] !== keys[k]);
        line(!notTrusted.length, notTrusted.length ? `Ledger key(s) ${notTrusted.map(esc).join(", ")} are not ones witness ${esc(w)} was set up to trust`
          : `The ${used.length} ledger key(s) used are ones witness ${esc(w)} trusts`);
      }
      const mine = ((await getJSON(`${w}/v1/logs`)).logs || []).find((l) => l.origin === origin);
      if (!mine) { line(null, `Witness ${esc(w)} has not cosigned this log yet`); continue; }
      const ok = await containsWitnessed(leaves, mine.tree_size, mine.root_hash);
      line(ok, ok ? `The log contains everything witness ${esc(w)} cosigned (size ${mine.tree_size})`
        : `<strong>History changed.</strong> Witness ${esc(w)} cosigned size ${esc(mine.tree_size)}, but the ledger served ${recs.length} records that don't contain it (records dropped or rewritten)`);
    }
    if (!failed) {
      saves.innerHTML = `<button type="button" class="ghost" id="saveL">Save the ledger keys used (pin them)</button>` +
        (Object.keys(wkeys).length ? ` <button type="button" class="ghost" id="saveW">Save the witness keys used</button>` : "");
      $("saveL").addEventListener("click", () => download("ledger-keys.json", keys));
      if ($("saveW")) $("saveW").addEventListener("click", () => download("witness-keys.json", wkeys));
    }
    finish();
  } catch (e) { line(false, esc(e.message)); finish(e.message); }
});
