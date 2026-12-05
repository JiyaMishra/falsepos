/* ProofPath web UI: plain JavaScript, no framework. Every number shown comes from the API. */
"use strict";
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));

/* ---------------------------------------------------------------- glossary (plain words for jargon) */
const GLOSSARY = {
  "false positive": "The scanner raised an alarm, but the code is actually safe.",
  "CWE": "Common Weakness Enumeration: a standard number for a kind of security weakness, e.g. CWE-862 = missing authorization check.",
  "route": "A way into the flagged code from outside: a web endpoint, a filter, a scheduled job or a main method, followed call by call.",
  "entry point": "Where outside input first reaches the application: a web endpoint, filter, scheduled job, message listener or main method.",
  "guard": "A check on the route that stops misuse before the flagged line runs, e.g. an access check, an allowlist or an encoder.",
  "FP confidence": "False-positive confidence, 0-100: how strongly the evidence says the scanner was wrong. High = the code looks safe.",
  "evidence quality": "0-100: how complete and checkable the cited evidence is. High = a reviewer can verify every claim quickly.",
  "snapshot": "A read-only copy of the repository at the commit that was scanned. ProofPath never changes it.",
  "inventory": "The application register: who uses the app, where it runs, how users sign in, which data it holds.",
  "profile": "Which configuration set is deployed (e.g. prod or dev). Some settings only apply in some profiles.",
  "seal": "A fingerprint (SHA-256) of every input, rule and setting behind this result. Same inputs, same seal.",
  "audit chain": "Every action is recorded with the fingerprint of the one before it, so any later change shows up.",
  "SAST": "Static analysis: a scanner that reads source code without running it.",
  "SCA": "Software composition analysis: a scanner that checks library versions against known advisories.",
  "risk": "Severity × uncertainty. Severe findings the evidence cannot settle come first.",
  "rule": "A documented pattern (from the rule catalogue) that can show a finding is a false positive, with the evidence it needs and the facts that would rule it out.",
};
function term(text, key = text) {
  const tip = GLOSSARY[key] || GLOSSARY[key.toLowerCase()] || "";
  return tip ? `<span class="term" tabindex="0" data-tip="${esc(tip)}" aria-label="${esc(text + ': ' + tip)}">${esc(text)}</span>` : esc(text);
}

/* ---------------------------------------------------------------- verdict colours (green / amber / red) */
const VERDICT = {
  LIKELY_FALSE_POSITIVE: {text: "False positive", icon: "✓", hint: "Evidence says the code is safe as it stands.", action: "Probably safe. Check the proof, then accept it."},
  NEEDS_MANUAL_REVIEW: {text: "Needs review", icon: "!", hint: "Evidence is missing or points both ways: a person must look.", action: "Look at it yourself: something is missing or conflicting."},
  LIKELY_VALID: {text: "True positive", icon: "✕", hint: "Evidence shows a real route to the problem.", action: "Probably a real problem. It should be fixed."},
};
function badge(v) {
  const x = VERDICT[v];
  return x ? `<span class="badge v-${v}" title="${esc(x.hint)}"><span aria-hidden="true">${x.icon}</span>${x.text}</span>`
           : `<span class="badge v-none">Not analysed</span>`;
}
const sev = s => `<span class="pill sev-${esc(s)}">${esc((s || "").toLowerCase())}</span>`;

/* ---------------------------------------------------------------- API helper, errors, toasts */
async function api(path, opts = {}) {
  const init = {...opts, headers: {"Content-Type": "application/json", ...(opts.headers || {})}};
  if (opts.body && typeof opts.body !== "string") init.body = JSON.stringify(opts.body);
  let res;
  try { res = await fetch(path, init); } catch (e) { throw new Error("Cannot reach the ProofPath server. Is it still running?"); }
  const type = res.headers.get("content-type") || "";
  const data = type.includes("json") ? await res.json() : await res.text();
  if (!res.ok) { const err = new Error((data && data.detail) ? (Array.isArray(data.detail) ? data.detail.map(d => d.msg).join("; ") : data.detail) : `Request failed (${res.status})`); err.status = res.status; throw err; }
  return data;
}
function toast(msg) {
  const box = $("#toast"); while (box.children.length >= 2) box.firstChild.remove();
  const d = document.createElement("div"); d.textContent = msg; box.append(d);
  setTimeout(() => d.remove(), 3500);
}
function showError(msg, retry) {
  const b = $("#banner");
  b.innerHTML = `<strong>Something went wrong.</strong> <span>${esc(msg)}</span>` +
    (retry ? ` <button id="retry">Try again</button>` : "") + ` <button class="ghost" id="dismiss" aria-label="Dismiss">✕</button>`;
  b.hidden = false;
  if (retry) $("#retry").onclick = () => { b.hidden = true; retry(); };
  $("#dismiss").onclick = () => { b.hidden = true; };
}
const loading = (msg = "Loading…") => `<div class="card empty"><span class="spin"></span> ${esc(msg)}</div>`;
function emptyState(title, text) {
  return `<div class="card empty"><div class="big">${esc(title)}</div><p class="sub">${text}</p>
    <div class="row-flex" style="justify-content:center"><button class="primary" data-act="demo">Load demo data</button>
    <button data-act="upload">Upload</button></div></div>`;
}

/* ---------------------------------------------------------------- popover and modal */
function popover(anchor, html) {
  const p = $("#pop"); p.innerHTML = html + `<div style="text-align:right;margin-top:8px"><button class="ghost" id="pop-close">Close</button></div>`;
  p.hidden = false;
  const r = anchor.getBoundingClientRect();
  p.style.top = `${window.scrollY + r.bottom + 6}px`;
  p.style.left = `${Math.max(8, Math.min(window.scrollX + r.left, window.scrollX + document.documentElement.clientWidth - p.offsetWidth - 8))}px`;
  $("#pop-close").onclick = closePop; $("#pop-close").focus();
}
function closePop() { $("#pop").hidden = true; }
function modal(html) { const m = $("#modal"); m.innerHTML = `<div class="box" role="dialog" aria-modal="true">${html}</div>`; m.hidden = false; return m; }
function closeModal() { $("#modal").hidden = true; }
document.addEventListener("click", e => {
  if (!$("#pop").hidden && !$("#pop").contains(e.target) && !e.target.closest("[data-explain]")) closePop();
  const act = e.target.closest("[data-act]");
  if (act && act.dataset.act === "demo") loadDemo();
  if (act && act.dataset.act === "upload") openUpload();
});

/* ---------------------------------------------------------------- analysis with progress (F4) */
async function runAnalysis(ids) {
  const box = modal(`<h2>Analysing findings</h2><p class="sub" id="pg-text">Tracing every route into each flagged line…</p>
    <div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="100"><i style="width:0"></i></div>
    <p class="small muted" id="pg-cur"></p>`);
  try {
    let job = await api("/api/analyse", {method: "POST", body: {finding_ids: ids || null}});
    while (job.status === "running") {
      $(".progress i", box).style.width = job.percent + "%";
      $(".progress", box).setAttribute("aria-valuenow", job.percent);
      $("#pg-text").textContent = `${job.done} of ${job.total} findings analysed`;
      $("#pg-cur").textContent = job.current ? `Now: ${job.current}` : "";
      await new Promise(r => setTimeout(r, 150));
      job = await api(`/api/analyse/${job.job_id}`);
    }
    closeModal();
    if (job.status === "failed") throw new Error(job.error);
    toast(`Analysed ${job.total} finding(s).`);
  } catch (e) { closeModal(); showError(e.message, () => runAnalysis(ids)); throw e; }
}
function wireFindingAnalysis(root) {
  $$("[data-analyse-finding]", root).forEach(button => {
    button.onclick = async () => {
      button.disabled = true;
      try {
        await runAnalysis([button.dataset.analyseFinding]);
        await route();
      } catch (error) {
        showError(error.message, () => button.click());
      } finally {
        button.disabled = false;
      }
    };
  });
}
async function loadDemo() {
  try {
    const r = await api("/api/demo", {method: "POST"});
    toast(`Loaded ${r.loaded} findings.`);
    await runAnalysis();
    toast("All set. Start with the amber and red items.");
    location.hash = "#/dashboard"; route();
  } catch (e) { showError(e.message, loadDemo); }
}

/* ---------------------------------------------------------------- plain-language tip bar (what to do on this page) */
function setHint(html) { const h = $("#hint"); if (!html) { h.hidden = true; h.innerHTML = ""; return; } h.innerHTML = `<b>Tip:</b> ${html}`; h.hidden = false; }
const HINTS = {
  check: "Pick the findings file and the source code zip, then press the button. You will see the result right here.",
  workbench: "This is your to-do list, most urgent first. <b>Click any row</b> to open it. Use the filters to narrow the list.",
  finding: "Read the coloured box first (the answer and why). Then check the evidence. Then record <b>your decision</b> at the bottom.",
  apps: "Type or pick an application ID to see what is known about it. Missing facts make every verdict for that app less certain.",
  repos: "These are read-only copies of the code. Tick the ones you want checked, then press <b>Analyse selected</b>.",
  audit: "Every decision and action is recorded here, in order, and cannot be changed without it showing.",
};
/* ---------------------------------------------------------------- progress bar (Load, Analyse, Review, Export) */
function journeyHtml(d) {
  return `<ol class="jsteps">${PPJ.steps(d).map(s => `<li class="jstep ${s.state}"${s.state === "now" ? ' aria-current="step"' : ""}><span class="jdot">${s.state === "done" ? "✓" : s.number}</span>${esc(s.label)}</li>`).join("")}</ol>`;
}
async function refreshJourney() {
  const n = $("#journey");
  try { const d = await api("/api/dashboard"); n.innerHTML = journeyHtml(d); n.hidden = false; }
  catch (e) { n.hidden = true; }
}
/* ---------------------------------------------------------------- router */
/* ---------------------------------------------------------------- long lists: 10 per page, or load 10 more as you scroll */
const PAGE = 10;
function paginate(list, items, anchor = list) {
  if (!items.length || items.length <= PAGE || list.dataset.paged) return;
  list.dataset.paged = "1";
  const bar = document.createElement("div"); bar.className = "pager small"; bar.setAttribute("role", "navigation"); bar.setAttribute("aria-label", "More results");
  anchor.after(bar);
  let page = 0, shown = PAGE, io = null;
  const mode = () => localStorage.getItem("pp-listmode") === "scroll" ? "scroll" : "pages";
  const pages = Math.ceil(items.length / PAGE);
  function render() {
    if (io) { io.disconnect(); io = null; }
    const m = mode(), from = m === "pages" ? page * PAGE : 0, to = m === "pages" ? Math.min(items.length, (page + 1) * PAGE) : Math.min(items.length, shown);
    items.forEach((el, i) => { el.hidden = !(i >= from && i < to); });
    const toggle = `<button class="ghost small" id="pg-mode">${m === "pages" ? "Load as I scroll instead" : "Use pages instead"}</button>`;
    if (m === "pages") {
      const nums = [...Array(pages).keys()].filter(i => i === 0 || i === pages - 1 || Math.abs(i - page) <= 1);
      let last = -1, btns = "";
      for (const i of nums) { if (i - last > 1) btns += `<span class="muted">…</span>`; btns += `<button class="pg-n ${i === page ? "on" : ""}" data-p="${i}" ${i === page ? 'aria-current="page"' : ""}>${i + 1}</button>`; last = i; }
      bar.innerHTML = `<span>Showing ${from + 1}–${to} of ${items.length}</span><button id="pg-prev" ${page ? "" : "disabled"}>Previous</button>${btns}<button id="pg-next" ${page < pages - 1 ? "" : "disabled"}>Next</button>${toggle}`;
      $$("[data-p]", bar).forEach(b => { b.onclick = () => { page = +b.dataset.p; render(); list.scrollIntoView({block: "nearest"}); }; });
      $("#pg-prev", bar).onclick = () => { page--; render(); list.scrollIntoView({block: "nearest"}); };
      $("#pg-next", bar).onclick = () => { page++; render(); list.scrollIntoView({block: "nearest"}); };
    } else {
      const more = to < items.length;
      bar.innerHTML = `<span>Showing 1–${to} of ${items.length}</span>${more ? `<button id="pg-more">Load ${Math.min(PAGE, items.length - to)} more</button>` : `<span class="muted">All loaded</span>`}${toggle}`;
      if (more) {
        $("#pg-more", bar).onclick = () => { shown += PAGE; render(); };
        if ("IntersectionObserver" in window) { io = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) { shown += PAGE; render(); } }, {rootMargin: "80px"}); io.observe(bar); }
      }
    }
    $("#pg-mode", bar).onclick = () => { localStorage.setItem("pp-listmode", m === "pages" ? "scroll" : "pages"); page = 0; shown = PAGE; render(); };
    if (typeof wbSel !== "undefined" && list.id === "wb") { wbSel = 0; highlight(); }
  }
  render();
}
function applyPagination(root) {
  $$("table.t", root).forEach(t => { const rows = t.tBodies[0] ? [...t.tBodies[0].rows] : []; if (rows.length > PAGE && t.querySelector("thead")) paginate(t, rows); });
  $$("ol.timeline, ul.ev, section ul:not(.guards):not(.gaps):not(.chain)", root).forEach(u => { if (u.children.length > PAGE && !u.closest("table")) paginate(u, [...u.children]); });
  const groups = new Map();
  $$(".route", root).forEach(r => groups.set(r.parentElement, [...(groups.get(r.parentElement) || []), r]));
  groups.forEach(rs => paginate(rs[0], rs, rs[rs.length - 1]));
}
const VIEWS = {};
async function route() {
  closePop();
  const [path, query] = (location.hash.replace(/^#\/?/, "") || "dashboard").split("?");
  const [name, arg] = path.split("/");
  route.params = new URLSearchParams(query || "");
  const view = VIEWS[name] ? name : "dashboard";
  setHint(HINTS[view] || "");
  refreshJourney();
  $$("nav a").forEach(a => a.classList.toggle("on", a.dataset.nav === (view === "finding" ? "workbench" : view)));
  const main = $("#view");
  main.innerHTML = loading();
  try { await VIEWS[view](main, decodeURIComponent(arg || "")); applyPagination(main); }
  catch (e) { main.innerHTML = `<div class="card empty"><div class="big">This page could not load</div><p class="sub">${esc(e.message)}</p><button id="again">Try again</button></div>`; $("#again").onclick = route; }
}
window.addEventListener("hashchange", route);

/* ---------------------------------------------------------------- 8.1 dashboard (F6) */
VIEWS.dashboard = async main => {
  const d = await api("/api/dashboard");
  if (!d.total) {
    setHint("New here? Choose Load demo data to see recommendations on practice findings.");
    main.innerHTML = `<section class="card welcome"><h1>Welcome to ProofPath</h1>
      <p class="lead">Security scanners raise alarms, and many turn out to be false alarms. ProofPath checks the code behind each alarm and shows you the evidence, so you can decide in minutes instead of hours. It only recommends: <b>it never closes anything on its own</b>.</p>
      <div class="steps">
        <div class="step"><b>1</b><h3>Load some alarms</h3><p>Use the practice data with one click, or upload your own scanner file (JSON or CSV).</p></div>
        <div class="step"><b>2</b><h3>It investigates</h3><p>ProofPath follows every route to the flagged line and checks for protection. It takes a few seconds.</p></div>
        <div class="step"><b>3</b><h3>You decide</h3><p>Read the answer and the proof, then accept it, override it, or ask for a closer look.</p></div></div>
      <div class="row-flex"><button class="primary cta" id="w-demo">Try it with practice data (1 click)</button>
        <button id="w-up">Upload</button><button class="ghost" id="w-tour">Show me around</button></div>
      <h3 style="margin-top:22px">What the three colours mean</h3>
      <div class="legend">${Object.keys(VERDICT).map(k => `<div>${badge(k)}<div style="margin-top:6px">${esc(VERDICT[k].action)}</div></div>`).join("")}</div></section>`;
    $("#w-demo").onclick = loadDemo; $("#w-up").onclick = openUpload; $("#w-tour").onclick = () => startTour("tour");
    return;
  }
  if (!d.analysed) {
    setHint("Your findings are loaded. Press <b>Analyse all</b> to let ProofPath investigate them.");
    main.innerHTML = `<div class="card empty"><div class="big">${d.total} findings loaded, none checked yet</div><p class="sub">Press the button and ProofPath will follow every route to each flagged line.</p><button class="primary cta" id="an">Analyse all</button></div>`; $("#an").onclick = async () => { await runAnalysis(); route(); }; return; }
  setHint("Analysis is done. Start with the <b>amber</b> and <b>red</b> cards: click one to see its list, or click a row below.");
  const v = d.by_verdict, t = d.time_saved_estimate;
  d.queue = PPJ.queueOrder(d.queue);
  const na = PPJ.nextAction(d), sp = PPJ.split(v);
  const nextCard = `<div class="grid g2" id="tour-next" style="margin-bottom:14px"><section class="card next"><div class="small muted">Next best action</div>
      <h2>${esc(na.title)}</h2><p class="sub">${esc(na.text)}</p><button class="primary" id="next-go">${esc(na.button)}</button></section>
    <section class="card"><div class="small muted">Where the findings stand</div><div class="splitbar" role="img" aria-label="${sp.map(s => `${s.count} ${VERDICT[s.key].text}`).join(", ")}">${sp.map(s => `<span class="v-${s.key}" style="flex:${s.count}"></span>`).join("")}</div>
      <div class="legend-row">${sp.map(s => `<span class="small">${badge(s.key)} ${s.count}</span>`).join(" ")}</div>
      <p class="small muted">Nothing is closed until a person decides.</p></section></div>`;
  const bars = obj => { const max = Math.max(...Object.values(obj), 1); return Object.entries(obj).map(([k, n]) => `<div class="bar"><span>${esc(k)}</span><i style="width:${Math.round(220 * n / max)}px"></i><b>${n}</b></div>`).join(""); };
  main.innerHTML = `<h1>Summary</h1><p class="sub">${d.analysed} of ${d.total} findings analysed. Analyst sign-off pending for ${d.awaiting_review} findings.</p>
  ${nextCard}<div class="grid g3" id="tour-verdicts">${Object.keys(VERDICT).map(k => `<a class="card click vcard v-${k}" href="#/workbench?verdict=${k}" style="text-decoration:none;color:inherit">
      <div>${badge(k)}</div><div class="big">${v[k] || 0}</div><div class="small muted">${VERDICT[k].hint}</div><div class="small" style="margin-top:6px"><b>What to do:</b> ${esc(VERDICT[k].action)}</div></a>`).join("")}
    <div class="card"><div class="muted small">Analyst time saved <span class="pill">estimate</span></div><div class="big">${t.hours_saved} h</div>
      <details class="small"><summary>How this is estimated</summary><ul>${t.assumptions.map(a => `<li>${esc(a)}</li>`).join("")}</ul>
      ${t.minutes_manual} min by hand vs ${t.minutes_with_proofpath} min with ProofPath.</details></div></div>
  <div class="grid g2" style="margin-top:14px">
    <div class="card"><h2>Analyst sign-off queue <span class="muted small">(ordered by ${term("risk")})</span></h2>
      <table class="t"><thead><tr><th>Finding</th><th>Severity</th><th>Recommendation</th><th>Risk</th></tr></thead><tbody>
      ${d.queue.map(r => `<tr class="row" data-id="${esc(r.finding_id)}"><td><b>${esc(r.finding_id)}</b><br><span class="small muted">${esc(r.title || "")}</span></td><td>${sev(r.severity)}</td><td>${badge(r.verdict)}</td><td>${r.risk}</td></tr>`).join("")}
      </tbody></table></div>
    <div class="card"><h2>By severity</h2>${bars(d.by_severity)}<h2 style="margin-top:14px">By scan type</h2>${bars(d.by_scan_type)}
      <p class="small muted">${d.guard_triggered} finding(s) looked safe but had thin evidence, so the guard sent them to a person.
      ${d.duplicates} duplicate(s) were detected.</p></div></div>
  ${d.load_errors.length ? `<div class="card" style="margin-top:14px"><h2>Rows that could not be loaded (${d.load_errors.length})</h2><ul class="small">${d.load_errors.map(e => `<li>${esc(e)}</li>`).join("")}</ul></div>` : ""}`;
  $$("tr.row", main).forEach(tr => tr.onclick = () => { location.hash = `#/finding/${tr.dataset.id}`; });
  $("#next-go").onclick = () => na.action === "demo" ? loadDemo() : na.action === "analyse" ? runAnalysis().then(route) : (location.hash = na.href);
};

/* ---------------------------------------------------------------- start */
$("#btn-demo").onclick = loadDemo;
$("#btn-upload").onclick = openUpload;
window.addEventListener("DOMContentLoaded", route);  // after every view below is registered

/* ---------------------------------------------------------------- 8.2 upload (F1) */
function openUpload() {
  modal(`<h2>Upload</h2>
    <div class="row-flex"><button class="primary" id="pick-source">Upload source folder</button>
      <button id="pick-scans">Upload scan results</button><button id="up-cancel">Cancel</button></div>
    <p class="small" id="upload-status" role="status"></p>`);
  $("#pick-source").onclick = () => $("#source-folder").click();
  $("#pick-scans").onclick = openScanUpload;
  $("#up-cancel").onclick = () => { closeModal(); $("#btn-upload").focus(); };
  $("#pick-source").focus();
}

function openScanUpload() {
  modal(`<h2>Upload scan results</h2>
    <p class="small muted">Select one or more JSON or CSV scanner exports, or import all exports in a folder and its subfolders.</p>
    <div class="row-flex"><button class="primary" id="pick-scan-files">Select files</button>
      <button id="pick-scan-folder">Select folder</button><button id="scan-back">Back</button></div>
    <p class="small" id="scan-status" role="status"></p>`);
  $("#pick-scan-files").onclick = () => $("#scan-files").click();
  $("#pick-scan-folder").onclick = () => $("#scan-folder").click();
  $("#scan-back").onclick = () => { openUpload(); $("#pick-scans").focus(); };
  $("#pick-scan-files").focus();
}

async function previewSource(files) {
  if (!files.length) return;
  const uploadStatus = $("#upload-status");
  try {
    if (uploadStatus) uploadStatus.textContent = "Checking folder contents…";
    const policy = await api("/api/code/policy");
    const selection = await FolderUpload.selectSource(files, policy);
    modal(`<h2>Upload source folder</h2>
      <p><b>${esc(selection.root)}</b> contains ${selection.kept.length} file(s) after ignore and safety rules. ${selection.skipped} skipped. UTF-8 files will be uploaded.</p>
      <label>Repository name from the scan results <input id="source-name" maxlength="80" value="${esc(selection.root)}"></label>
      <p class="small muted">Use the same name as the repository or snapshot in the findings.</p>
      <div class="row-flex"><button class="primary" id="source-send">Upload source</button><button id="source-cancel">Back</button></div>
      <p class="small" id="source-status" role="status"></p>`);
    $("#source-cancel").onclick = openUpload;
    $("#source-name").focus();
    const send = $("#source-send"), status = $("#source-status"), nameField = $("#source-name");
    let replacingName, archive;
    send.onclick = async () => {
      const name = nameField.value.trim();
      if (!/^[\p{L}\p{N}_.-]{1,80}$/u.test(name)) { status.textContent = "Use 1–80 letters, numbers, dots, dashes or underscores."; return; }
      send.disabled = true;
      status.textContent = "Uploading source…";
      try {
        if (!archive) archive = b64(await FolderUpload.sourceZip(selection, policy.max_zip_bytes));
        const result = await api("/api/code", {method: "POST", body: {name, content_base64: archive,
          replace: name === replacingName, include_text_files: true}});
        const n = PPP.uploadNotice(result);
        modal(`<h2>Source folder uploaded</h2><p>${esc(name)} · ${result.files} file(s) loaded.</p>
          <div class="row-flex">${n.rescanIds.length ? '<button class="primary" id="up-rescan">Analyse matching findings</button>' : ''}
            <button id="source-scans">Upload scan results</button><button id="up-notnow">Close</button></div>`);
        $("#source-scans").onclick = openScanUpload;
        $("#up-notnow").onclick = () => { closeModal(); route(); };
        if ($("#up-rescan")) $("#up-rescan").onclick = async () => { closeModal(); await runAnalysis(n.rescanIds); location.hash = "#/workbench"; route(); };
        $("#source-scans").focus();
      } catch (error) {
        status.textContent = error.message;
        if (error.status === 409) { replacingName = name; send.textContent = "Replace existing source"; }
      } finally { send.disabled = false; }
    };
    nameField.oninput = () => { send.textContent = "Upload source"; replacingName = undefined; };
  } catch (error) {
    if (uploadStatus?.isConnected) uploadStatus.textContent = error.message;
    else showError(error.message);
  }
}

async function analyseUploaded(ids) {
  closeModal();
  await runAnalysis(ids);
  location.hash = "#/workbench";
  route();
}

async function uploadScans(files) {
  const exports = Array.from(files)
    .filter(file => /\.(json|csv)$/i.test(file.name))
    .map(file => ({file, path: file.webkitRelativePath || file.name}));
  if (!exports.length) {
    const message = "Select at least one JSON or CSV scanner export.";
    const status = $("#scan-status");
    if (status) status.textContent = message;
    else showError(message, openScanUpload);
    return;
  }
  modal('<h2>Uploading scan results</h2><p role="status" id="scan-progress"></p>');
  const progress = $("#scan-progress");
  const ids = new Set(), issues = [];
  let loaded = 0;
  for (const {file, path} of exports) {
    progress.textContent = `Reading ${path}…`;
    try {
      const result = await api("/api/upload", {method: "POST", body: {filename: file.name, content: await file.text()}});
      loaded += result.loaded;
      const notice = PPP.uploadNotice(result);
      for (const id of [...result.finding_ids, ...notice.rescanIds]) ids.add(id);
      for (const issue of [...result.errors, ...notice.warnings]) issues.push(`${path}: ${issue}`);
      if (result.duplicates.length) issues.push(`${path}: ${result.duplicates.length} possible duplicate(s).`);
    } catch (error) { issues.push(`${path}: ${error.message}`); }
  }
  modal(`<h2>Scan results uploaded</h2><p>${loaded} finding(s) loaded from ${exports.length} selected export(s).</p>
    ${issues.length ? `<p>${issues.length} upload note(s)</p><ul class="small">${issues.slice(0, 30).map(item => `<li>${esc(item)}</li>`).join("")}</ul>` : ""}
    <div class="row-flex"><button class="primary" id="up-an" ${ids.size ? "" : "disabled"}>Analyse now</button>
      <button id="up-close">Close</button></div>`);
  $("#up-close").onclick = () => { closeModal(); route(); };
  $("#up-an").onclick = () => analyseUploaded([...ids]);
  $(ids.size ? "#up-an" : "#up-close").focus();
}

$("#source-folder").onchange = e => { previewSource([...e.target.files]); e.target.value = ""; };
$("#scan-files").onchange = $("#scan-folder").onchange = e => {
  if (e.target.files.length) uploadScans(e.target.files);
  e.target.value = "";
};
document.addEventListener("dragover", e => e.preventDefault());
document.addEventListener("drop", e => {
  e.preventDefault();
  if (e.dataTransfer.files.length) uploadScans(e.dataTransfer.files);
});

/* ---------------------------------------------------------------- 8.2 application context (F2) */
const FIELD_LABELS = {application_type: "What it is", internet_exposure: "Who can reach it", hosting_zone: "Where it runs",
  technology_stack: "Built with", authentication_pattern: "How users sign in", data_classification: "Data it holds",
  deployment_profile: ["Deployed configuration", "profile"], repository_mapping: "Repositories", trust_boundaries: "Trust boundaries",
  upstream_dependencies: "Calls into this app", downstream_dependencies: "This app calls", notes: "Notes"};
function contextTable(ctx, missing) {
  return `<table class="t">${Object.entries(FIELD_LABELS).map(([k, lab]) => {
    const [text, key] = Array.isArray(lab) ? lab : [lab, null];
    let v = ctx ? ctx[k] : null;
    if (k === "repository_mapping" && v) v = v.map(m => `${m.repository_name} @ ${m.expected_branch || "?"} ${(m.expected_commit || "").slice(0, 8)}`);
    const shown = Array.isArray(v) ? (v.length ? `<ul style="margin:0;padding-left:18px">${v.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : "") : esc(v || "");
    const none = missing.includes(k) ? `<span class="badge v-NEEDS_MANUAL_REVIEW">missing: lowers confidence</span>` : `<span class="muted">none</span>`;
    return `<tr><th style="width:34%">${key ? term(text, key) : esc(text)}</th><td>${shown || none}</td></tr>`;
  }).join("")}</table>`;
}
function findingsTable(rows) {
  if (!rows.length) return `<p class="muted">No findings for this application are loaded.</p>`;
  return `<table class="t"><thead><tr><th>Finding</th><th>Severity</th><th>Where</th><th>Recommendation</th></tr></thead><tbody>${rows.map(r =>
    `<tr class="row" data-id="${esc(r.finding_id)}"><td><b>${esc(r.finding_id)}</b><br><span class="small muted">${esc(r.title || "")}</span></td><td>${sev(r.severity)}</td><td class="small"><code>${esc(r.location || "")}</code></td><td>${badge(r.verdict)}</td></tr>`).join("")}</tbody></table>`;
}
const openRows = el => $$("tr.row", el).forEach(tr => { tr.onclick = e => { if (!e.target.closest("button")) location.hash = `#/finding/${tr.dataset.id}`; }; });
VIEWS.apps = async (main, appId) => {
  const apps = await api("/api/apps");
  main.innerHTML = `<h1>Application context</h1><p class="sub">Type an application ID to see what the ${term("inventory")} says about it. Missing facts lower confidence in every verdict for that application.</p>
    <form class="row-flex card" id="app-form" style="margin-bottom:14px"><label for="app-id"><b>Application ID</b></label>
    <input id="app-id" list="app-ids" placeholder="e.g. APP-T35-TIX" value="${esc(appId)}" style="padding:7px;border:1px solid var(--line);border-radius:8px;min-width:240px">
    <datalist id="app-ids">${apps.map(a => `<option value="${esc(a.app_id)}">${esc(a.application_type || "")} (${a.findings} findings)</option>`).join("")}</datalist>
    <button class="primary">Show context</button></form><div id="app-out"></div>`;
  $("#app-form").onsubmit = e => { e.preventDefault(); location.hash = `#/apps/${encodeURIComponent($("#app-id").value.trim())}`; };
  const out = $("#app-out");
  if (!appId) {
    out.innerHTML = `<div class="grid g3">${apps.map(a => `<a class="card click" href="#/apps/${esc(a.app_id)}" style="text-decoration:none;color:inherit"><b>${esc(a.app_id)}</b><div class="small muted">${esc(a.application_type || "type unknown")}</div><div class="small">${a.findings} finding(s)${a.missing.length ? ` · ${a.missing.length} fact(s) missing` : ""}</div></a>`).join("")}</div>`;
    return;
  }
  out.innerHTML = loading();
  const c = await api(`/api/context/${encodeURIComponent(appId)}`);
  if (!c.found) {
    out.innerHTML = `<div class="card empty"><div class="big">No inventory record for ${esc(appId)}</div><p class="sub">Findings for this application are analysed without context, and their confidence is lowered.</p>${findingsTable(c.findings)}</div>`;
    openRows(out); return;
  }
  out.innerHTML = `<div class="grid g2"><div class="card"><h2>${esc(appId)}</h2>${contextTable(c.context, c.missing)}</div>
    <div class="card"><h2>Its findings (${c.findings.length})</h2>${findingsTable(c.findings)}</div></div>`;
  openRows(out);
};


/* ---------------------------------------------------------------- Check my code: upload both files, one button, see the result */
VIEWS.check = async main => {
  main.innerHTML = `<h1>Check my code</h1><p class="sub">Three steps: pick the scanner findings, pick the source code, press the button. ProofPath loads both, checks only those findings against that code, and shows what it found. Nothing is closed for you.</p>
    <section class="card" id="ck-card"><ol class="small" style="margin:0 0 12px 18px"><li>The <b>findings file</b> from your code scanner (.json or .csv).</li><li>A <b>zip of the source code</b> the scanner checked (one repository).</li><li>Press <b>Upload and check</b>.</li></ol>
      <div class="row-flex" style="align-items:flex-end"><label class="small">1. Findings file<br><input type="file" id="ck-find" accept=".json,.csv"></label>
        <label class="small">2. Source code zip<br><input type="file" id="ck-zip" accept=".zip"></label>
        <button class="primary" id="ck-go">3. Upload and check</button></div>
      <p class="small" id="ck-msg" role="status"></p></section><div id="ck-out"></div>`;
  const step = (t) => { $("#ck-msg").textContent = t; };
  $("#ck-go").onclick = async () => {
    const ff = $("#ck-find").files[0], zf = $("#ck-zip").files[0], out = $("#ck-out"); out.innerHTML = "";
    if (!ff || !zf) { step("Pick both files first: the findings file and the source code zip."); return; }
    if (!/\.(json|csv)$/i.test(ff.name)) { step(`"${ff.name}" is not a .json or .csv file.`); return; }
    $("#ck-go").disabled = true;
    try {
      step("Step 1 of 3: loading the findings…");
      const up = await api("/api/upload", {method: "POST", body: {filename: ff.name, content: await ff.text()}});
      if (!up.finding_ids.length) throw new Error(`No readable findings in ${ff.name}. ${up.errors.slice(0, 3).join(" ")}`);
      const repos = up.repositories;
      let name = zf.name.replace(/\.zip$/i, "");
      if (!repos.includes(name)) {
        if (repos.length === 1) name = repos[0];
        else throw new Error(`The zip is named "${name}" but the findings point to: ${repos.join(", ") || "no repository"}. Rename the zip to match one of them.`);
      }
      step(`Step 2 of 3: loading the code for ${name}…`);
      const code = await api("/api/code", {method: "POST", body: {name, content_base64: b64(await zf.arrayBuffer()), replace: true}});
      step(`Step 3 of 3: checking ${up.finding_ids.length} finding(s) against ${code.files} files…`);
      await runAnalysis(up.finding_ids);
      step("");
      const rows = (await api("/api/findings")).filter(r => up.finding_ids.includes(r.finding_id));
      const by = k => rows.filter(r => r.verdict === k).length;
      const waiting = rows.filter(r => r.snapshot_id !== name);
      out.innerHTML = `<section class="card" style="margin-top:14px"><h2>Result</h2>
        <p>Checked <b>${rows.length}</b> finding(s) against <b>${esc(name)}</b> (${code.files} files, ${code.java_files} Java).${up.errors.length ? ` <span class="small">${up.errors.length} note(s): ${esc(up.errors.slice(0, 2).join("; "))}</span>` : ""}</p>
        <div class="row-flex">${["LIKELY_VALID", "NEEDS_MANUAL_REVIEW", "LIKELY_FALSE_POSITIVE"].map(k => `${badge(k)} <b>${by(k)}</b>`).join(" &nbsp; ")}</div>
        ${waiting.length ? `<p class="small">${waiting.length} finding(s) point to a different repository name and were not matched with this code: ${esc(waiting.map(w => w.finding_id).join(", "))}.</p>` : ""}
        <table class="t small" style="margin-top:10px"><thead><tr><th>Finding</th><th>Severity</th><th>Where</th><th>Answer</th><th>False-positive confidence</th><th>Evidence quality</th></tr></thead><tbody>
        ${rows.sort((x, y) => ({LIKELY_VALID: 0, NEEDS_MANUAL_REVIEW: 1, LIKELY_FALSE_POSITIVE: 2}[x.verdict] - {LIKELY_VALID: 0, NEEDS_MANUAL_REVIEW: 1, LIKELY_FALSE_POSITIVE: 2}[y.verdict]) || x.finding_id.localeCompare(y.finding_id)).map(r =>
          `<tr><td><a href="#/finding/${encodeURIComponent(r.finding_id)}"><b>${esc(r.finding_id)}</b></a><br><span class="muted">${esc(r.title || "")}</span></td><td>${esc(r.severity)}</td><td><code>${esc(r.location)}</code></td><td>${badge(r.verdict)}</td><td>${r.fp_confidence == null ? "-" : Math.round(r.fp_confidence)}</td><td>${r.reference == null ? "-" : Math.round(r.reference)}</td></tr>`).join("")}
        </tbody></table>
        <div class="row-flex" style="margin-top:12px"><a class="btn" href="#/workbench">Review these now</a><span class="small muted">Open a row to see the evidence and record your decision. Reports are on each finding page.</span></div></section>`;
      applyPagination(out);
      toast(`Checked ${rows.length} finding(s).`);
    } catch (e) { step(""); showError(e.message); }
    finally { $("#ck-go").disabled = false; }
  };
};

/* ---------------------------------------------------------------- 8.2 repository selection (F3) */
async function localFolderCard() {
  let st; try { st = await api("/api/local"); } catch (e) { return ""; }
  if (!st.enabled) return `<section class="card" style="margin-bottom:14px"><h2>Use your own code folder</h2><p class="small muted">Available in the desktop app (<code>python -m proofpath.desktop</code>), where ProofPath runs on your computer and can read a folder you choose. Read-only: nothing is uploaded or changed.</p></section>`;
  const native = !!(window.pywebview && window.pywebview.api && window.pywebview.api.pick_folder);
  return `<section class="card" id="local-card" style="margin-bottom:14px"><h2>Add a code folder from this computer</h2>
    <p class="small muted">ProofPath reads source and config files only. It never writes, never runs the code, and skips secret-looking files (such as .env and keys).</p>
    ${st.waiting_for_code.length ? `<p class="small"><b>Findings waiting for code:</b> ${st.waiting_for_code.map(n => `<button class="ghost small" data-fill="${esc(n)}">${esc(n)}</button>`).join(" ")}</p>` : ""}
    <div class="row-flex" style="align-items:flex-end"><label class="small">Folder<br><input id="lc-path" style="padding:6px;border:1px solid var(--line);border-radius:8px;min-width:300px" placeholder="/Users/you/projects/my-repo"></label>
      ${native ? `<button id="lc-browse">Browse…</button>` : ""}
      <label class="small">Repository name in the findings<br><input id="lc-name" style="padding:6px;border:1px solid var(--line);border-radius:8px" placeholder="same as repository_name"></label>
      <button class="primary" id="lc-add">Add folder</button></div>
    <p class="small" id="lc-msg" role="status"></p>
    ${st.folders.length ? `<h3>Added from this computer</h3><ul class="small">${st.folders.map(f => `<li><b>${esc(f.snapshot_id)}</b>: ${f.files} files (${f.java_files} Java)${f.commit ? `, commit ${esc(f.commit.slice(0, 8))}` : ", commit unknown"}${f.branch ? ` on ${esc(f.branch)}` : ""}. Skipped ${f.skipped.secret_like} secret-like, ${f.skipped.too_large} too large.</li>`).join("")}</ul>` : ""}</section>`;
}
function uploadCodeCard() {
  return `<section class="card" id="zip-card" style="margin-bottom:14px"><h2>Upload code as a zip</h2>
    <p class="small muted">Zip one repository and pick it here. It is read in memory only: never saved, never run. Secret-looking files (.env, keys) and build folders are skipped. Limit 30 MB.</p>
    <div class="row-flex" style="align-items:flex-end"><label class="small">Zip file<br><input type="file" id="zc-file" accept=".zip"></label>
      <label class="small">Repository name in the findings<br><input id="zc-name" style="padding:6px;border:1px solid var(--line);border-radius:8px" placeholder="same as repository_name"></label>
      <button class="primary" id="zc-go">Upload code</button></div>
    <p class="small" id="zc-msg" role="status"></p><div id="zc-prompt"></div></section>`;
}
function b64(buf) { let s = ""; const u = new Uint8Array(buf); for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); }
function wireUploadCard() {
  const card = $("#zip-card"); if (!card) return;
  $("#zc-file").onchange = () => { const f = $("#zc-file").files[0]; if (f && !$("#zc-name").value) $("#zc-name").value = f.name.replace(/\.zip$/i, ""); };
  const send = async replace => {
    const f = $("#zc-file").files[0], msg = $("#zc-msg"); if (!f) { msg.textContent = "Choose a zip file first."; return; }
    msg.textContent = "Uploading…"; $("#zc-prompt").innerHTML = "";
    try {
      const r = await api("/api/code", {method: "POST", body: JSON.stringify({name: $("#zc-name").value.trim(), content_base64: b64(await f.arrayBuffer()), replace})});
      const n = PPP.uploadNotice(r);
      msg.textContent = `Loaded ${r.snapshot_id}: ${r.files} files (${r.java_files} Java).${r.replaced ? " Replaced the earlier copy." : ""}`;
      $("#zc-prompt").innerHTML = `<p>${esc(r.prompt)}</p><div class="row-flex">${n.showPrompt ? `<button class="primary" id="zc-rescan">Re-scan ${n.rescanIds.length} finding(s)</button>` : ""}<button id="zc-notnow">Not now</button></div>`;
      if ($("#zc-rescan")) $("#zc-rescan").onclick = async () => { await runAnalysis(n.rescanIds); route(); };
      $("#zc-notnow").onclick = () => route();
    } catch (e) {
      if (e.status === 409) { msg.textContent = e.message; $("#zc-prompt").innerHTML = `<div class="row-flex"><button id="zc-replace">Replace</button><button id="zc-cancel">Cancel</button></div>`;
        $("#zc-replace").onclick = () => send(true); $("#zc-cancel").onclick = () => { $("#zc-prompt").innerHTML = ""; msg.textContent = ""; }; }
      else msg.textContent = e.message;
    }
  };
  $("#zc-go").onclick = () => send(false);
}
function wireLocalCard() {
  const card = $("#local-card"); if (!card) return;
  $$("[data-fill]", card).forEach(b => b.onclick = () => { $("#lc-name").value = b.dataset.fill; });
  if ($("#lc-browse")) $("#lc-browse").onclick = async () => {
    const p = await window.pywebview.api.pick_folder();
    if (p) { $("#lc-path").value = p; if (!$("#lc-name").value) $("#lc-name").value = p.split(/[\\/]/).filter(Boolean).pop(); }
  };
  $("#lc-add").onclick = async () => {
    const msg = $("#lc-msg"); msg.textContent = "Reading the folder…";
    try {
      const r = await api("/api/local/add", {method: "POST", body: JSON.stringify({path: $("#lc-path").value, name: $("#lc-name").value || null})});
      toast(`Added ${r.snapshot_id}: ${r.files} files. Press Analyse selected to use it.`); route();
    } catch (e) { msg.textContent = e.message; }
  };
}
VIEWS.repos = async main => {
  const [repos, rows, localCard] = await Promise.all([api("/api/repos"), api("/api/findings"), localFolderCard()]);
  main.innerHTML = `<h1>Code snapshots</h1><p class="sub">Each ${term("snapshot")} is a local, read-only copy of a repository at the scanned commit. Nothing is downloaded; nothing is changed. Pick the ones to analyse.</p>
    <div class="card"><table class="t"><thead><tr><th><input type="checkbox" id="all" aria-label="Select all"></th><th>Snapshot</th><th>Source</th><th>Files</th><th>Commit / branch</th><th>Findings loaded</th></tr></thead><tbody>
    ${repos.map(r => `<tr><td><input type="checkbox" class="pick" value="${esc(r.snapshot_id)}" ${r.findings ? "" : "disabled"} aria-label="Select ${esc(r.snapshot_id)}"></td><td><b>${esc(r.snapshot_id)}</b></td><td><span class="pill">${esc(r.kind)}</span></td><td>${r.files} (${r.java_files} Java)</td><td class="small"><code>${esc((r.commit || "").slice(0, 10) || "-")}</code> ${esc(r.branch || "")}</td><td>${r.findings}</td></tr>`).join("")}
    </tbody></table><div class="row-flex" style="margin-top:10px"><button class="primary" id="an-sel" disabled>Analyse selected</button><span class="small muted" id="sel-n">Nothing selected.</span></div></div>`;
  main.insertAdjacentHTML("afterbegin", localCard + uploadCodeCard()); wireLocalCard(); wireUploadCard();
  const picks = () => $$(".pick:checked").map(x => x.value);
  const update = () => { const n = picks().length; $("#an-sel").disabled = !n; $("#sel-n").textContent = n ? `${n} snapshot(s) selected` : "Nothing selected."; };
  $$(".pick").forEach(x => { x.onchange = update; });
  $("#all").onchange = e => { $$(".pick:not(:disabled)").forEach(x => { x.checked = e.target.checked; }); update(); };
  $("#an-sel").onclick = async () => {
    const ids = rows.filter(r => picks().includes(r.snapshot_id)).map(r => r.finding_id);
    try { await runAnalysis(ids); location.hash = "#/workbench"; } catch (e) { /* the banner already explains */ }
  };
};

/* ---------------------------------------------------------------- 8.3 workbench (F5, F25) */
const FILTERS = ["verdict", "severity", "cwe", "app", "scan_type", "review", "q", "sort"];
const INVESTIGATION_STATUS = {
  "not started": "Not started", "in progress": "In progress", "awaiting review": "Awaiting review",
  "needs further review": "Further review requested", reviewed: "Reviewed",
};
function findingAnalysisButton(row) {
  const label = row.verdict ? "Re-analyse" : "Analyse";
  return `<button class="small" data-analyse-finding="${esc(row.finding_id)}" aria-label="${label} ${esc(row.finding_id)}"
    ${row.investigation_status === "in progress" ? "disabled" : ""}>${label}</button>`;
}
let wbSel = 0;
VIEWS.workbench = async main => {
  const p = route.params, all = await api("/api/findings");
  if (!all.length) { main.innerHTML = emptyState("No findings loaded yet", "Load the demo or upload a scanner export to start."); return; }
  const qs = new URLSearchParams(); FILTERS.forEach(k => { if (p.get(k)) qs.set(k, p.get(k)); });
  const rows = await api(`/api/findings?${qs}`);
  const opts = (key, label, values, names = {}) => `<label class="small">${label}<br><select data-f="${key}"><option value="">All</option>${
    [...new Set(values)].filter(Boolean).sort().map(v => `<option value="${esc(v)}" ${p.get(key) === String(v) ? "selected" : ""}>${esc(names[v] || v)}</option>`).join("")}</select></label>`;
  main.innerHTML = `<h1>Findings</h1><p class="sub">${rows.length} of ${all.length} shown. Sorted by ${term("risk")} unless you choose otherwise. Keys: <kbd>j</kbd>/<kbd>k</kbd> move, <kbd>Enter</kbd> open, <kbd>/</kbd> search.</p>
  <div class="card row-flex" id="tour-filters" style="margin-bottom:12px;align-items:flex-end">
    <label class="small">Search<br><input data-f="q" id="wb-q" value="${esc(p.get("q") || "")}" placeholder="ID, title, file…" style="padding:6px;border:1px solid var(--line);border-radius:8px"></label>
    ${opts("verdict", "Recommendation", Object.keys(VERDICT), Object.fromEntries(Object.entries(VERDICT).map(([k, v]) => [k, v.text])))}
    ${opts("severity", "Severity", all.map(r => r.severity))}
    ${opts("cwe", "Weakness (CWE)", all.map(r => r.cwe))}
    ${opts("app", "Application", all.map(r => r.application_id))}
    ${opts("scan_type", "Scan type", all.map(r => r.scan_type))}
    ${opts("review", "Analyst status", ["awaiting review", "needs further review", "reviewed"],
      {"awaiting review": "Sign-off pending", "needs further review": "Further review requested", "reviewed": "Reviewed"})}
    <label class="small">Sort by<br><select data-f="sort">${[["risk", "Risk (severity × uncertainty)"], ["severity", "Severity"], ["fp", "FP confidence"], ["id", "ID"]].map(([v, t]) => `<option value="${v}" ${(p.get("sort") || "risk") === v ? "selected" : ""}>${t}</option>`).join("")}</select></label>
    <button class="ghost" id="wb-clear">Clear filters</button></div>
  ${rows.length ? `<div class="card" style="padding:0;overflow:auto"><table class="t" id="wb"><thead><tr><th>Finding</th><th>Action</th><th>${term("CWE")}</th><th>Source</th><th>Severity</th><th>Scanner confidence</th><th>Recommendation</th>
    <th>${term("FP confidence")}</th><th>${term("Evidence", "evidence quality")}</th><th>${term("Risk", "risk")}</th><th>Investigation status</th><th>Final disposition</th></tr></thead><tbody>
    ${rows.map(r => `<tr class="row" data-id="${esc(r.finding_id)}" tabindex="-1"><td><b>${esc(r.finding_id)}</b>${r.duplicate_of ? ` <span class="pill" title="Same weakness, file and lines as ${esc(r.duplicate_of)}">duplicate</span>` : ""}<br>
      <span class="small">${esc(r.title || "")}</span><br><span class="small muted">${esc(r.why || "")}</span></td>
      <td>${findingAnalysisButton(r)}</td><td>${esc(r.cwe || "")}${r.category ? `<br><span class="small muted">${esc(r.category)}</span>` : ""}</td>
      <td class="small">${esc(r.repository || "–")}${r.file_path ? `<br><code>${esc(r.file_path.split("/").pop())}</code>` : ""}</td>
      <td>${sev(r.severity)}</td><td>${esc(r.scanner_confidence || "–")}</td><td>${badge(r.verdict)}${r.guard_triggered ? `<br><span class="small muted" title="High FP confidence but thin evidence">guard applied</span>` : ""}</td>
      <td>${r.fp_confidence == null ? "–" : `<button class="ghost num" data-explain="fp_confidence" data-fid="${esc(r.finding_id)}" title="Explain this score">${r.fp_confidence}</button>`}</td>
      <td>${r.reference == null ? "–" : `<button class="ghost num" data-explain="reference" data-fid="${esc(r.finding_id)}" title="Explain this score">${r.reference}</button>`}</td><td>${r.risk}</td>
      <td class="small">${INVESTIGATION_STATUS[r.investigation_status]}</td>
      <td>${r.review.final_label ? badge(r.review.final_label) : "–"}</td></tr>`).join("")}
    </tbody></table></div>` : `<div class="card empty"><div class="big">No findings match these filters</div><button id="wb-clear2">Clear filters</button></div>`}`;
  const go = () => { const q = new URLSearchParams(); $$("[data-f]", main).forEach(el => { if (el.value) q.set(el.dataset.f, el.value); }); location.hash = `#/workbench?${q}`; };
  $$("select[data-f]", main).forEach(el => { el.onchange = go; });
  $("#wb-q").onkeydown = e => { if (e.key === "Enter") go(); };
  [$("#wb-clear"), $("#wb-clear2")].forEach(b => { if (b) b.onclick = () => { location.hash = "#/workbench"; }; });
  openRows(main);
  wireFindingAnalysis(main);
  wbSel = Math.min(wbSel, rows.length - 1);
  highlight();
};
function highlight() {
  const trs = $$("#wb tr.row:not([hidden])"); trs.forEach((tr, i) => tr.classList.toggle("sel", i === wbSel));
  if (trs[wbSel]) trs[wbSel].scrollIntoView({block: "nearest"});
}
function workbenchKeys(e) {
  const trs = $$("#wb tr.row:not([hidden])"); if (!trs.length) return false;
  if (e.key === "j" || e.key === "ArrowDown") { wbSel = Math.min(wbSel + 1, trs.length - 1); highlight(); return true; }
  if (e.key === "k" || e.key === "ArrowUp") { wbSel = Math.max(wbSel - 1, 0); highlight(); return true; }
  if (e.key === "Enter") { location.hash = `#/finding/${trs[wbSel].dataset.id}`; return true; }
  if (e.key === "/") { $("#wb-q").focus(); return true; }
  return false;
}

/* ---------------------------------------------------------------- keyboard (all views) */
const KEYS = [];  // [view, key, description]; filled in by each view below
document.addEventListener("keydown", e => {
  if (e.target.matches("input, textarea, select") || e.metaKey || e.ctrlKey || e.altKey) {
    if (e.key === "Escape") e.target.blur();
    return;
  }
  if (e.key === "Escape") { closePop(); closeModal(); return; }
  if (e.key === "?") { showKeys(); return; }
  if (e.target.closest("button, a, summary")) return;
  const view = (location.hash.replace(/^#\/?/, "") || "dashboard").split(/[/?]/)[0];
  if (view === "workbench" && workbenchKeys(e)) { e.preventDefault(); return; }
  if (view === "finding" && current?.verdict && findingKeys(e)) e.preventDefault();
});
function showKeys() {
  modal(`<h2>Keyboard shortcuts</h2><table class="t">
    <tr><td><kbd>?</kbd></td><td>This list</td></tr><tr><td><kbd>Esc</kbd></td><td>Close a popup</td></tr>
    <tr><th colspan=2>Findings list</th></tr><tr><td><kbd>j</kbd> / <kbd>k</kbd></td><td>Next / previous finding</td></tr>
    <tr><td><kbd>Enter</kbd></td><td>Open the selected finding</td></tr><tr><td><kbd>/</kbd></td><td>Search</td></tr>
    <tr><th colspan=2>One finding</th></tr>${KEYS.map(([k, d]) => `<tr><td><kbd>${esc(k)}</kbd></td><td>${esc(d)}</td></tr>`).join("")}
    </table><p><button id="k-close">Close</button></p>`);
  $("#k-close").onclick = closeModal; $("#k-close").focus();
}
$("#btn-keys").onclick = showKeys;

/* ---------------------------------------------------------------- 8.4 finding detail (F7) */
const SECTIONS = [];  // [order, (d) => html, (d, el) => wire-up]; later tasks add path view, receipts, panels, review
let current = null;   // detail of the finding on screen
function codeBlock(lines, path) {
  if (!lines || !lines.length) return `<p class="muted small">No code to show.</p>`;
  return `<div class="code" aria-label="Code from ${esc(path || "")}">${lines.map(l => `<div class="ln${l.flagged ? " hit" : ""}"><span>${l.n}</span><code>${esc(l.text) || " "}</code></div>`).join("")}</div>`;
}
const cite = loc => loc ? `<a href="#" class="cite" data-path="${esc(loc.file_path)}" data-start="${loc.start_line || 1}" data-end="${loc.end_line || loc.start_line || 1}" title="Show this code"><code>${esc(loc.file_path.split("/").pop())}:${loc.start_line || "?"}</code></a>` : "";
async function showCite(a) {
  try {
    const c = await api(`/api/findings/${encodeURIComponent(current.finding.finding_id)}/code?path=${encodeURIComponent(a.dataset.path)}&start=${a.dataset.start}&end=${a.dataset.end}`);
    popover(a, `<b class="small">${esc(c.path)}</b>${codeBlock(c.lines, c.path)}`);
  } catch (e) { popover(a, `<p>${esc(e.message)}</p>`); }
}
function evidenceList(items, empty) {
  return items.length ? `<ul class="ev">${items.map(([rule, e]) => `<li><span class="pill" title="${esc(rule.title)}">${esc(rule.rule_id)}</span> ${esc(e.explanation)} ${cite(e.location)}</li>`).join("")}</ul>` : `<p class="muted small">${empty}</p>`;
}
function scannerEvidence(d) {
  const f = d.finding, rule = d.scanner_rule;
  return `<div class="grid g2" style="margin-top:14px">
    <section class="card"><h2>What the scanner says</h2><p><b>${esc(f.title || "")}</b></p><p>${esc(f.description || "No description given.")}</p>
      <table class="t small"><tr><th>Where</th><td><code>${esc(f.file_path || "?")}:${esc(f.line_number || "?")}${f.end_line && f.end_line !== f.line_number ? "-" + esc(f.end_line) : ""}</code></td></tr>
      <tr><th>Repository</th><td>${esc(f.repository_name || "not given")}${f.branch ? `<br>Branch ${esc(f.branch)}` : ""}${f.commit ? `<br><code>${esc(f.commit)}</code>` : ""}</td></tr>
      <tr><th>Scanner rule</th><td>${esc(f.scanner_rule_id || "not given")}${rule ? `<br>${esc(rule.name)} · ${esc(rule.severity)}` : ""}</td></tr>
      <tr><th>Scanner confidence</th><td>${esc(f.scanner_confidence || "not given")}${rule?.confidence_meaning ? `<br>${esc(rule.confidence_meaning)}` : ""}</td></tr>
      ${f.affected_version ? `<tr><th>Affected version</th><td>${esc(f.affected_version)}</td></tr>` : ""}
      ${f.remediation_guidance ? `<tr><th>Suggested fix</th><td>${esc(f.remediation_guidance)}</td></tr>` : ""}
      ${f.missing_fields?.length ? `<tr><th>Fields the scanner left empty</th><td>${esc(f.missing_fields.join(", "))}</td></tr>` : ""}</table>
      ${rule ? `<h3>What this rule detects</h3><p class="small">${esc(rule.detection)}</p>
        <p class="small"><b>${esc(rule.cwe_name)}</b><br>${esc(rule.cwe_description)}</p>
        <h3>Documented scanner limitations</h3>
        <ul class="small">${rule.known_limitations.map(item => `<li>${esc(item)}</li>`).join("")}</ul>`
        : f.scanner_rule_id ? '<p class="small muted">No matching scanner rule is available in the organizer package.</p>' : ""}</section>
    <section class="card"><h2>The code it points at</h2><p class="small muted">${esc(d.location.message)} ${esc(d.target_note || "")}</p>${codeBlock(d.location.lines, f.file_path)}</section></div>`;
}
VIEWS.finding = async (main, fid) => {
  let d;
  try { d = await api(`/api/findings/${encodeURIComponent(fid)}?analyse_if_missing=false`); }
  catch (e) { main.innerHTML = `<div class="card empty"><div class="big">Finding ${esc(fid)} is not loaded</div><p class="sub">${esc(e.message)}</p><a href="#/workbench">Back to findings</a></div>`; return; }
  current = d;
  const f = d.finding, v = d.verdict;
  const header = `<div class="row-flex" style="justify-content:space-between"><div><h1>${esc(f.finding_id)}: ${esc(f.title || "")}</h1>
    ${v ? staleTagsHtml(d, f.finding_id) : ""}
    <p class="sub">${sev(f.severity)} ${term("CWE")}-${esc(f.cwe)} · ${f.application_id ? `<a href="#/apps/${esc(f.application_id)}">${esc(f.application_id)}</a>` : "no application ID"} · snapshot <b>${esc(f.snapshot_id)}</b> · ${esc(f.scan_type || "scan type unknown")}</p></div>
    ${findingAnalysisButton(d.row)}</div>`;
  const back = '<p class="small"><a href="#/workbench">← All findings</a></p>';
  if (!v) {
    main.innerHTML = `${back}${header}<p role="status">${INVESTIGATION_STATUS[d.row.investigation_status]}</p>${scannerEvidence(d)}`;
    wireFindingAnalysis(main);
    return;
  }
  const x = VERDICT[v.label];
  const sup = [], con = [];
  v.rule_results.forEach(r => { r.evidence.forEach(e => sup.push([r, e])); r.contradictions.forEach(e => con.push([r, e])); });
  const checks = Object.entries(d.verification).filter(([k]) => k !== "notes");
  const guide = localStorage.getItem("pp-guide-off") ? "" : `<section class="card guide" id="pp-guide"><h2>How to read this page</h2>
    <ol><li><b>The coloured box</b> is ProofPath's answer, with the reason in plain words.</li>
    <li><b>The two evidence boxes</b> show what points to "safe" and what points to "real".</li>
    <li><b>Your decision</b> (bottom of the page) is the only thing that settles it.</li></ol>
    <button class="ghost" id="guide-off">Got it, hide this</button></section>`;
  main.innerHTML = `${back}${guide}${header}
  <section class="card verdict-box v-${v.label}" id="tour-verdict" aria-label="Recommendation">
    <div class="row-flex">${badge(v.label)}<span class="small muted">${x.hint}</span>${v.guard_triggered ? `<span class="pill" title="High FP confidence with weak evidence is never trusted">guard applied</span>` : ""}</div>
    <p class="why"><b>Why:</b> ${esc(v.why)}</p><p><b>What would change it:</b> ${esc(v.what_would_change)}</p>${changeConditionsHtml(v)}${lookAlikesHtml(v)}
    <div class="row-flex" id="scores"></div></section>
  ${scannerEvidence(d)}
  <div class="grid g2" style="margin-top:14px" id="tour-evidence">
    <section class="card ev-sup"><h2>Evidence it is safe <span class="small muted">(supports a false positive)</span></h2>${evidenceList(sup, "No rule found all the evidence it needs to call this safe.")}</section>
    <section class="card ev-con"><h2>Evidence it is real <span class="small muted">(contradicts a false positive)</span></h2>${evidenceList(con, "Nothing found contradicts the false-positive idea.")}</section></div>
  <div id="sections"></div>
  <div class="grid g2" style="margin-top:14px">
    <section class="card"><h2>Open questions</h2>${v.missing_information.length ? `<ul>${v.missing_information.map(m => `<li>${esc(m)}</li>`).join("")}</ul>` : `<p class="muted small">None: everything the verdict needs is in the snapshot.</p>`}
      <h3>Assumptions</h3>${v.assumptions.length ? `<ul class="small">${v.assumptions.map(a => `<li>${esc(a)}</li>`).join("")}</ul>` : `<p class="muted small">None.</p>`}</section>
    <section class="card"><h2>Scan details checked</h2><table class="t small">${checks.map(([k, ok]) => `<tr><th>${esc(k.replace(/_/g, " "))}</th><td>${ok === true ? "✓ confirmed" : ok === false ? "✕ does not match" : "? could not check"}${d.verification.notes && d.verification.notes[k] ? `<br><span class="muted">${esc(d.verification.notes[k])}</span>` : ""}</td></tr>`).join("")}</table>
      <h3>Similar past cases</h3>${d.history.length ? `<ul class="small">${d.history.map(h => `<li><b>${esc(h.case_id)}</b> ${h.relation === "SUPPORTS" ? "matches" : "differs"} (${esc(VERDICT[h.disposition] ? VERDICT[h.disposition].text : h.disposition)}): ${esc(h.explanation)}</li>`).join("")}</ul>` : `<p class="muted small">No past case with the same weakness.</p>`}</section></div>`;
  wireFindingAnalysis(main);
  const goff = $("#guide-off"); if (goff) goff.onclick = () => { localStorage.setItem("pp-guide-off", "1"); $("#pp-guide").remove(); };
  const holder = $("#sections");
  SECTIONS.sort((a, b) => a[0] - b[0]).forEach(([, html]) => holder.insertAdjacentHTML("beforeend", html(d)));
  SECTIONS.forEach(([, , wire]) => wire && wire(d, main));
};
document.addEventListener("click", e => { const a = e.target.closest("a.cite"); if (a) { e.preventDefault(); showCite(a); } });

/* ---------------------------------------------------------------- 8.5 path view (F19) */
const ROUTE = {GUARDED: ["Protected", "LIKELY_FALSE_POSITIVE", "✓"], UNGUARDED: ["No check on this route", "LIKELY_VALID", "✕"],
  UNRESOLVED: ["Can't tell: code missing", "NEEDS_MANUAL_REVIEW", "?"]};
const GUARD = {PRESENT: ["g-ok", "✓", "protects"], INSUFFICIENT: ["g-weak", "~", "not enough"], UNKNOWN: ["g-unk", "?", "cannot check"], ABSENT: ["g-no", "✕", "open"]};
SECTIONS.push([10, d => {
  const v = d.verdict, paths = v.paths;
  const intro = d.pathless
    ? `Routes are shown for context only: this kind of weakness is decided by the rule evidence (configuration, versions, literals), not by checks on the way in.`
    : `Every ${term("route")} from an ${term("entry point", "entry point")} to the flagged line, each checked on its own for a ${term("guard")}. One unprotected route is enough for a real problem.`;
  const body = paths.length ? paths.map((p, i) => {
    const [label, cls, icon] = ROUTE[p.status];
    return `<div class="route v-${cls}${p.status === "UNGUARDED" ? " open" : ""}">
      <div class="row-flex"><b>Route ${i + 1}: ${esc(p.entry_point)}</b><span class="badge v-${cls}"><span aria-hidden="true">${icon}</span>${label}</span><span class="pill">${esc(p.entry_kind.replace(/_/g, " ").toLowerCase())}</span></div>
      <ol class="chain">${p.steps.map((s, k) => `<li><code>${esc(s.symbol)}</code> ${cite(s.location)}${k === p.steps.length - 1 ? ` <span class="pill">flagged code</span>` : ""}</li>`).join("")}</ol>
      ${p.guards.length ? `<ul class="guards">${p.guards.map(g => { const gw = PPP.guardWording(g, d.finding.cwe); const [c0, ic0, w0] = GUARD[g.status]; const [c, ic, w] = gw.protects === false ? ["g-weak", "~", "identifies the user only"] : [c0, ic0, w0]; return `<li class="${c}"><span aria-hidden="true">${ic}</span> <b>${esc(g.name)}</b> <span class="small">(${w})</span>: ${esc(gw.text || g.reason)} ${cite(g.location)}</li>`; }).join("")}</ul>` : `<p class="small muted">No check of any kind was found on this route.</p>`}
      ${p.gaps.length ? `<ul class="gaps">${p.gaps.map(g => `<li>Missing: ${esc(g)}</li>`).join("")}</ul>` : ""}</div>`;
  }).join("") : `<p>${d.dead_ends.length ? `No route reaches the flagged code. The callers stop at <code>${esc(d.dead_ends.join(", "))}</code>, which nothing calls.` : esc(d.target_note || "No route could be traced.")}</p>`;
  return `<section class="card" style="margin-top:14px" id="tour-paths"><h2>Routes into the flagged code (${paths.length})</h2><p class="small muted">${intro}</p>
    <p class="proof"><b>Proof:</b> ${esc(v.proof)}</p>${body}</section>`;
}]);

/* ---------------------------------------------------------------- 8.6 score receipts (F9, F22) */
const SCORE_INFO = {
  fp_confidence: {name: "FP confidence", key: "FP confidence", marks: t => [t["likely_valid.max_fp_confidence"], t["likely_false_positive.min_fp_confidence"]]},
  reference: {name: "Evidence quality", key: "evidence quality", marks: t => [t["likely_false_positive.min_reference_score"]]},
};
const FACTOR_HELP = {
  path_coverage: "Every way into the flagged line is a route. This is the share of routes that pass a protection for this kind of weakness. If the weakness is not decided by routes, the rule evidence is used instead.",
  guard_strength: "How good the protection is. A full check scores 100%, a partial one 30%, one that could not be read 20%, none 0%.",
  rule_support: "ProofPath keeps a catalogue of known safe patterns. This shows how much of the best matching pattern's required evidence was found in the code.",
  scanner_limitation: "Some scanner rules are known to miss context, for example checking one method at a time instead of the whole route. This credits that when it explains the finding.",
  history_support: "A past case with the same weakness was settled by the same deciding detail that is present here.",
  contradiction: "Evidence that points against the false-positive idea. Each piece takes points off, up to a limit.",
  unresolved_on_path: "A class, method or import on a route that is not in the code you gave. Each one takes points off, because the route cannot be fully checked.",
  citations_resolve: "Every file and line quoted as evidence should exist in the code and really contain what is quoted. This is the share that do.",
  path_complete: "The share of routes that were followed from an entry point all the way to the flagged line with no gaps.",
  entry_point_identified: "At least one real entry point (an endpoint, filter, job or main method) was found, or it was shown that none exists.",
  evidence_variety: "Evidence from more than one kind of source (code, configuration, build files, inventory) is easier to trust than evidence from one.",
  context_verified: "Checks that the scan details match what was supplied: commit, branch, deployment profile, inventory record and flagged lines.",
  open_unknown: "A fact the answer depends on that the code does not contain. Each one takes points off.",
  unresolved_citation: "A quoted file, method or line that does not exist. This should never happen, so it is shown clearly if it does.",
};
function waterfall(b, thresholds) {
  const all = [...b.factors, ...b.penalties];
  const num = n => (Math.round(n * 100) / 100);
  const rows = all.map(f => {
    const help = FACTOR_HELP[f.key] || (f.key.startsWith("unverified_") ? "Scan information that could not be matched to the code or the inventory. A fixed number of points is taken off." : "");
    const pts = `${f.contribution > 0 ? "+" : ""}${num(f.contribution)}`;
    const how = f.contribution < 0 ? `Takes off ${num(-f.contribution)} points.` : `Weight ${f.weight} × ${Math.round(f.value * 100)}% applied = ${pts} points.`;
    return `<details class="wf-item"><summary><span class="wf-label">${esc(f.label)}</span><span class="wf-p ${f.contribution < 0 ? "neg" : "pos"}">${pts}</span></summary>
      <div class="wf-body">${help ? `<p><b>What it means:</b> ${esc(help)}</p>` : ""}${f.explanation ? `<p><b>Here:</b> ${esc(f.explanation)}</p>` : ""}<p class="small muted">${esc(how)}</p></div></details>`;
  }).join("");
  return `<div class="wf">${rows}<div class="wf-total"><span class="wf-label">Total</span><span class="wf-p">${num(b.total)} / 100</span></div>
    <p class="small muted">Open any line to see what it means. The total is the points added up, kept between 0 and 100.</p></div>`;
}
function classification(v, basis) {
  const t = v.thresholds, fp = v.fp_confidence.total, ref = v.reference.total;
  const rules = [
    ["guard", `FP confidence ≥ ${t["guard.high_fp_confidence"]} but evidence quality < ${t["guard.low_reference_score"]}: never trusted, goes to a person`, "NEEDS_MANUAL_REVIEW"],
    ["proven_fp", `FP confidence ≥ ${t["likely_false_positive.min_fp_confidence"]} and evidence quality ≥ ${t["likely_false_positive.min_reference_score"]}, and no unprotected route`, "LIKELY_FALSE_POSITIVE"],
    ["unguarded_route", `FP confidence ≤ ${t["likely_valid.max_fp_confidence"]} and one fully traced route with no check`, "LIKELY_VALID"],
    ["contradicted", `FP confidence ≤ ${t["likely_valid.max_fp_confidence"]} and hard evidence against a false positive (for configuration, secret, version and logging weaknesses)`, "LIKELY_VALID"],
    ["other", "Anything else: evidence is missing or points both ways", "NEEDS_MANUAL_REVIEW"],
  ];
  const hit = ["guard", "proven_fp", "unguarded_route", "contradicted"].includes(basis) ? basis : "other";
  return `<p class="small">This finding: FP confidence <b>${fp}</b>, evidence quality <b>${ref}</b>.</p>
    <table class="t small"><tr><th>Rule (checked in this order)</th><th>Result</th></tr>${rules.map(([k, text, lab]) =>
      `<tr${k === hit ? ` class="applied"` : ""}><td>${k === hit ? "▶ " : ""}${esc(text)}</td><td>${badge(lab)}</td></tr>`).join("")}</table>`;
}
function explainHtml(d, which) {
  const v = d.verdict, b = v[which], info = SCORE_INFO[which];
  return `<h3 style="margin-top:0">${term(info.name, info.key)}: ${b.total} / 100</h3>${waterfall(b, v.thresholds)}`;
}
const scoreChip = (b, which, thresholds) => { const s = PPJ.scoreBar(b.total, thresholds, which === "fp_confidence" ? "fp" : "ref");
  return `<span class="chip scorebar"><span>${esc(SCORE_INFO[which].name)} <b>${b.total}</b>/100</span>
    <span class="sbtrack" role="img" aria-label="${esc(SCORE_INFO[which].name)} ${b.total} out of 100"><i class="sbfill" style="width:${s.percent}%"></i>${s.marker == null ? "" : `<i class="sbmark" style="left:${s.marker}%"></i>`}</span>
    <button class="ghost small" data-explain="${which}">Why?</button></span>`; };
SECTIONS.push([20, d => `<section class="card" style="margin-top:14px" id="tour-receipt"><h2>Score receipts</h2>
  <p class="small muted">Every point comes from a listed factor with a fixed weight. Open a line to see what it means.</p>
  <div class="grid g2"><div><h3>${term("FP confidence")}: ${d.verdict.fp_confidence.total}</h3>${waterfall(d.verdict.fp_confidence, d.verdict.thresholds)}</div>
  <div><h3>${term("Evidence quality", "evidence quality")}: ${d.verdict.reference.total}</h3>${waterfall(d.verdict.reference, d.verdict.thresholds)}</div></div>
  <h3>How the recommendation follows from the scores</h3>${classification(d.verdict, d.decision_basis)}</section>`,
  d => {
    $("#scores").innerHTML = scoreChip(d.verdict.fp_confidence, "fp_confidence", d.verdict.thresholds) + scoreChip(d.verdict.reference, "reference", d.verdict.thresholds);
  }]);
document.addEventListener("click", async e => {
  const btn = e.target.closest("[data-explain]");
  if (!btn) return;
  e.preventDefault();
  const fid = btn.dataset.fid;
  try {
    const d = fid ? await api(`/api/findings/${encodeURIComponent(fid)}`) : current;
    popover(btn, explainHtml(d, btn.dataset.explain));
  } catch (err) { popover(btn, `<p>${esc(err.message)}</p>`); }
});

/* ---------------------------------------------------------------- 8.7 what would flip this + devil's advocate (F23, F24) */
SECTIONS.push([5, d => {
  const v = d.verdict;
  return `<div class="grid g2" style="margin-top:14px" id="tour-flip">
    <section class="card flip"><h2>What would flip this</h2><p class="small muted">The one fact that would change the recommendation, re-scored with the same rules.</p>
      <p class="big-text">${esc(v.what_would_change)}</p></section>
    <section class="card devil"><h2>Devil's advocate</h2><p class="small muted">The strongest argument for the opposite recommendation. Read it before you accept.</p>
      <p class="big-text">${esc(v.devils_advocate)}</p></section></div>`;
}]);

/* ---------------------------------------------------------------- 8.8 review, audit timeline, export, print (F13, F14, F15, F20) */
const reviewerName = () => localStorage.getItem("pp-reviewer") || "";
function auditList(events) {
  if (!events.length) return `<p class="muted small">Nothing recorded yet.</p>`;
  return `<ol class="timeline">${events.map(e => `<li><span class="small muted">${esc(new Date(e.timestamp).toLocaleString())}</span>
    <b>${esc(e.action)}</b> by ${esc(e.actor)}${e.finding_id ? ` · <a href="#/finding/${esc(e.finding_id)}">${esc(e.finding_id)}</a>` : ""}
    <div class="small muted">${esc(Object.entries(e.payload || {}).filter(([k]) => k !== "seal").map(([k, x]) => `${k}: ${x}`).join(" · "))}</div>
    <div class="small mono">#${e.seq} ${esc(e.hash.slice(0, 16))}… ← ${esc(e.prev_hash.slice(0, 10))}…</div></li>`).join("")}</ol>`;
}
const chainBadge = c => c.ok ? `<span class="badge v-LIKELY_FALSE_POSITIVE" title="${esc(c.reason)}">✓ Chain verified (${c.count} events)</span>`
  : `<span class="badge v-LIKELY_VALID" title="${esc(c.reason)}">✕ Chain broken at event ${c.broken_at}</span> <span class="small">${esc(c.reason)}</span>`;
SECTIONS.push([30, d => {
  const r = d.review, fid = d.finding.finding_id, rec = d.verdict.label;
  const others = Object.keys(VERDICT).filter(k => k !== rec);
  return `<section class="card review" style="margin-top:14px" id="tour-review"><h2>Your decision</h2>
    <p class="small muted">ProofPath only recommends. The finding stays open until a person decides here. Status: <b>${esc(r.status)}</b>${r.code_changed_since_review ? ` <span class="pill stale">code changed since review</span>` : ""}${r.final_label ? ` · final: ${badge(r.final_label)} by ${esc(r.reviewer)}` : ""}</p>
    <div class="row-flex"><label>Your name <input id="rv-name" value="${esc(reviewerName())}" placeholder="e.g. Priya (AppSec)" autocomplete="name"></label></div>
    <div class="row-flex" style="margin:10px 0">
      <button class="good" data-review="ACCEPT">Accept recommendation <kbd>a</kbd></button>
      <button class="bad" data-review="EDIT">Override recommendation <kbd>o</kbd></button>
      <button class="warn" data-review="NEEDS_REVIEW">Needs further review <kbd>n</kbd></button></div>
    <ul class="small muted btnhelp"><li><b>Accept</b>: you agree with the answer above.</li><li><b>Override</b>: you disagree and pick a different answer (a note is required).</li><li><b>Needs further review</b>: you cannot decide yet.</li></ul>
    <div id="rv-override" hidden class="row-flex"><label>Change to <select id="rv-label">${others.map(k => `<option value="${k}">${VERDICT[k].text}</option>`).join("")}</select></label>
      <span class="small muted">A note explaining why is required.</span></div>
    <label class="small" for="rv-notes">Notes (what you checked, why you decided)</label>
    <textarea id="rv-notes" rows="3" style="width:100%"></textarea>
    <div class="row-flex"><button class="primary" id="rv-save" disabled>Record decision</button><span id="rv-msg" class="small" role="status"></span></div>
    <h3>Export</h3><div class="row-flex">
      <a class="btn" href="/api/findings/${esc(fid)}/export?format=json" download>Download JSON <kbd>e</kbd></a>
      <a class="btn" href="/api/findings/${esc(fid)}/export?format=md" download>Download Markdown</a>
      <a class="btn" href="/api/findings/${esc(fid)}/export?format=html" target="_blank" rel="noopener" id="rv-print">Print-ready report <kbd>p</kbd></a>
      <span class="small muted">${term("Seal", "seal")}: <code>${esc((d.verdict.seal || "").slice(0, 23))}…</code></span></div>
    <h3>History of this finding <span id="rv-chain"></span></h3><div id="rv-audit">${loading()}</div></section>`;
}, async d => {
  const fid = d.finding.finding_id;
  let action = null;
  const pick = a => {
    action = a;
    $$("[data-review]").forEach(b => b.classList.toggle("chosen", b.dataset.review === a));
    $("#rv-override").hidden = a !== "EDIT";
    $("#rv-save").disabled = false;
    $("#rv-save").textContent = {ACCEPT: "Record: accept", EDIT: "Record: override", NEEDS_REVIEW: "Record: needs further review"}[a];
    (a === "ACCEPT" ? $("#rv-save") : $("#rv-notes")).focus();
  };
  $$("[data-review]").forEach(b => { b.onclick = () => pick(b.dataset.review); });
  window.pickReview = pick;
  $("#rv-name").onchange = e => localStorage.setItem("pp-reviewer", e.target.value.trim());
  $("#rv-save").onclick = async () => {
    const name = $("#rv-name").value.trim();
    if (!name) { $("#rv-msg").textContent = "Enter your name first: decisions are signed by a person."; $("#rv-name").focus(); return; }
    localStorage.setItem("pp-reviewer", name);
    const problem = PPP.noteProblem(action, $("#rv-notes").value);
    if (problem) { $("#rv-msg").innerHTML = `<span style="color:var(--red)">${esc(problem)}</span>`; $("#rv-notes").focus(); return; }
    try {
      await api(`/api/findings/${encodeURIComponent(fid)}/review`, {method: "POST", body: {action, reviewer: name,
        final_label: action === "EDIT" ? $("#rv-label").value : null, notes: $("#rv-notes").value}});
      toast("Decision recorded in the audit trail."); route();
    } catch (e) { $("#rv-msg").innerHTML = `<span style="color:var(--red)">${esc(e.message)}</span>`; }
  };
  try {
    const [events, chain] = await Promise.all([api(`/api/audit?finding_id=${encodeURIComponent(fid)}`), api("/api/audit/verify")]);
    $("#rv-audit").innerHTML = auditList(events); $("#rv-chain").innerHTML = chainBadge(chain);
  } catch (e) { $("#rv-audit").innerHTML = `<p class="small">${esc(e.message)}</p>`; }
}]);
function changeConditionsHtml(v) {
  const items = PPP.changeConditions(v);
  if (!items.length) return "";
  return `<div class="changes" id="pp-changes"><h3>What would change this</h3><ul>${items.map(c => `<li class="${c.changes ? "flips" : ""}">${esc(c.text)}
    ${c.changes ? `<span class="pill">would change the answer${c.labelAfter ? ` to ${esc((VERDICT[c.labelAfter] || {}).text || c.labelAfter)}` : ""}</span>` : ""}
    ${c.file ? ` <a href="#/finding/${esc(current && current.finding ? current.finding.finding_id : "")}" class="small" data-codeview="${esc(c.file)}:${esc(c.line == null ? "" : c.line)}"><code>${esc(c.file)}${c.line != null ? ":" + esc(c.line) : ""}</code></a>` : ""}</li>`).join("")}</ul>
    <p class="small muted">Each item is weighed on its own; settling several together can still change the verdict.</p></div>`;
}
function lookAlikesHtml(v) {
  const items = PPP.lookAlikes(v);
  if (!items.length) return "";
  return `<div class="lookalikes" id="pp-lookalikes"><h3>Look-alike past cases</h3><ul>${items.map(a => `<li>${esc(a.text)}${a.here ? ` <span class="small muted">(here: ${esc(a.here)})</span>` : ""}</li>`).join("")}</ul></div>`;
}
function staleTagsHtml(d, fid) {
  const s = PPP.staleInfo(d);
  return s.stale ? `<span class="pill stale" title="The code changed after this was analysed">code changed, re-scan</span> <button class="small" id="rescan-one" data-analyse-finding="${esc(fid)}">Re-scan</button>` : "";
}
function findingKeys(e) {
  const k = e.key.toLowerCase();
  if (k === "a") { pickReview("ACCEPT"); return true; }
  if (k === "o") { pickReview("EDIT"); return true; }
  if (k === "n") { pickReview("NEEDS_REVIEW"); return true; }
  if (k === "e") { $("a[download]").click(); return true; }
  if (k === "p") { $("#rv-print").click(); return true; }
  return false;
}
KEYS.push(["a", "Accept the recommendation"], ["o", "Override it (choose another outcome + note)"], ["n", "Mark as needing further review"],
  ["e", "Download the evidence package (JSON)"], ["p", "Open the print-ready report"]);

VIEWS.audit = async main => {
  const [events, chain] = await Promise.all([api("/api/audit"), api("/api/audit/verify")]);
  main.innerHTML = `<h1>Audit trail</h1><p class="sub">Every upload, analysis, decision and export, in order. Each entry carries the fingerprint of the one before it (an ${term("audit chain")}), so editing or deleting any entry is detected.</p>
    <div class="card"><div class="row-flex">${chainBadge(chain)}<button id="re-verify">Verify again</button></div>${auditList(events.slice().reverse())}</div>`;
  $("#re-verify").onclick = route;
};

/* ---------------------------------------------------------------- 8.9 live flip demo (try a change, in memory) */
SECTIONS.push([7, d => d.verdict.paths.length || d.verdict.rule_results.length ? `<section class="card tryit" style="margin-top:14px" id="tour-tryit">
  <h2>Try a fix <span class="pill">in memory only</span></h2>
  <p class="small muted">Edit a file and re-run the same rules to see whether the recommendation changes. The code on disk is never touched and the stored result stays as it is; the trial is noted in the audit trail.</p>
  <div class="row-flex"><button class="primary" id="ti-suggest">Suggest a fix</button><label class="small">File <input id="ti-path" list="ti-files" placeholder="path in the snapshot" style="min-width:320px"></label>
    <datalist id="ti-files">${[...new Set([d.finding.file_path, ...d.verdict.paths.flatMap(p => p.steps.map(s => s.location && s.location.file_path))].filter(Boolean))].map(f => `<option value="${esc(f)}">`).join("")}</datalist>
    <button id="ti-load">Open file</button></div>
  <p class="small" id="ti-note"></p>
  <textarea id="ti-code" rows="14" spellcheck="false" hidden style="width:100%;font-family:var(--mono);font-size:12.5px"></textarea>
  <div class="row-flex"><button class="primary" id="ti-run" hidden>Re-analyse with this change</button></div><div id="ti-out" aria-live="polite"></div></section>` : "",
d => {
  if (!$("#ti-run")) return;
  const fid = d.finding.finding_id;
  const open = async (path, content, note) => {
    try {
      if (content == null) {
        const c = await api(`/api/findings/${encodeURIComponent(fid)}/code?path=${encodeURIComponent(path)}&start=1&end=100000`);
        content = c.lines.map(l => l.text).join("\n") + "\n";
      }
      $("#ti-path").value = path; $("#ti-code").value = content; $("#ti-code").hidden = false; $("#ti-run").hidden = false;
      $("#ti-note").textContent = note || "Edit the code above, then re-analyse.";
    } catch (e) { $("#ti-note").textContent = e.message; }
  };
  $("#ti-suggest").onclick = async () => {
    try {
      const s = await api(`/api/findings/${encodeURIComponent(fid)}/whatif/suggest`);
      if (!s.path) { $("#ti-note").textContent = s.explanation; return; }
      await open(s.path, s.content, `${s.explanation} (line ${s.inserted_line}, copied from ${s.copied_from}).`);
      const ta = $("#ti-code"), at = s.content.split("\n").slice(0, s.inserted_line - 1).join("\n").length + 1;
      ta.focus(); ta.setSelectionRange(at, at + s.content.split("\n")[s.inserted_line - 1].length);
      ta.scrollTop = Math.max(0, (s.inserted_line - 4) * 17);
    } catch (e) { $("#ti-note").textContent = e.message; }
  };
  $("#ti-load").onclick = () => $("#ti-path").value.trim() && open($("#ti-path").value.trim());
  $("#ti-run").onclick = async () => {
    $("#ti-out").innerHTML = loading("Re-analysing…");
    try {
      const r = await api(`/api/findings/${encodeURIComponent(fid)}/whatif`, {method: "POST", body: {path: $("#ti-path").value.trim(), content: $("#ti-code").value, actor: reviewerName() || "demo"}});
      const col = x => `<div class="card vcard v-${x.label}"><div>${badge(x.label)}</div><p class="small">FP confidence <b>${x.fp_confidence}</b> · evidence quality <b>${x.reference}</b></p><p>${esc(x.why)}</p>
        <ul class="small">${x.routes.map(p => `<li>${esc(p.entry_point)}: ${ROUTE[p.status][0]}</li>`).join("")}</ul></div>`;
      $("#ti-out").innerHTML = `<h3>${r.flipped ? "The recommendation changes" : "The recommendation stays the same"} <span class="small muted">(${r.seconds}s)</span></h3>
        <div class="grid g2"><div><b>Now</b>${col(r.before)}</div><div><b>With your change</b>${col(r.after)}</div></div><p class="small muted">${esc(r.note)}</p>`;
    } catch (e) { $("#ti-out").innerHTML = `<p style="color:var(--red)">${esc(e.message)}</p>`; }
  };
}]);

/* ---------------------------------------------------------------- guided tour: spotlight "Show me" mode and the full Demo */
const TOUR_BASE = [
  {title: "Welcome to ProofPath", text: "Security scanners raise many alarms that turn out to be harmless. ProofPath reads the code behind each alarm and shows the evidence for and against it. A person always decides."},
  {title: "1. Load the data", text: "One click loads the practice findings (and the official cases if their zip is installed) and analyses them. You can also upload your own JSON or CSV.", at: "#btn-demo", go: "#/dashboard"},
  {title: "2. Your progress bar", text: "This bar shows where you are: Load, Analyse, Review, Export. It moves on as you work, so you are never lost.", at: "#journey", go: "#/dashboard"},
];
function tourSteps(rows) {
  const steps = TOUR_BASE.slice();
  const by = v => (rows || []).find(r => r.verdict === v && !r.duplicate_of);
  if (!rows || !rows.length) return steps.concat([{title: "Load data to continue", text: "Press Load demo data, then choose Show me again to see a false positive, a valid finding, an inconclusive case, the override, the audit trail and the export."}]);
  const fp = by("LIKELY_FALSE_POSITIVE"), valid = by("LIKELY_VALID"), nmr = by("NEEDS_MANUAL_REVIEW");
  const sample = fp || valid || nmr;
  if (!sample) return steps.concat([{title: "Analyse a finding", text: "Choose Analyse on a row to see its recommendation and evidence.", at: "#wb", go: "#/workbench"}]);
  steps.push({title: "3. Your summary", text: "Green, amber and red show how the findings split. The 'Next best action' card tells you the one thing to do now.", at: "#tour-verdicts", go: "#/dashboard"});
  if (fp) steps.push({title: `4. A likely false positive (${fp.finding_id})`, text: "The scanner flagged this, but the evidence shows the code is protected. Read the coloured box, then the proof below it.", at: "#tour-verdict", go: `#/finding/${fp.finding_id}`});
  if (valid) steps.push({title: `5. A likely valid finding (${valid.finding_id})`, text: "Here a real route reaches the flagged line with no protection. The routes list shows each path and whether it is guarded.", at: "#tour-paths", go: `#/finding/${valid.finding_id}`});
  if (nmr) steps.push({title: `6. An inconclusive case (${nmr.finding_id})`, text: "Key facts are missing, so ProofPath will not guess. It names what is missing and what would change the answer.", at: "#tour-flip", go: `#/finding/${nmr.finding_id}`});
  steps.push({title: "7. Override and record your decision", text: "Type your name, then accept, override or ask for more review. Your decision is signed and added to the record.", at: "#tour-review"});
  steps.push({title: "8. The audit trail", text: "Every action is listed in order. Each entry carries a fingerprint of the one before it, so edits would show.", at: "#view", go: "#/audit"});
  steps.push({title: "9. Export the evidence", text: "On any finding you can download or print a report with the evidence, scores, assumptions and your decision.", at: "#tour-review", go: `#/finding/${sample.finding_id}`});
  return steps;
}
function demoSteps(rows) {
  const by = v => (rows || []).find(r => r.verdict === v && !r.duplicate_of);
  const picked = PPJ.pickDemoCases(rows || []).map(p => (rows || []).find(r => r.finding_id === p.id)).filter(Boolean);
  const fp = picked.find(r => r.verdict === "LIKELY_FALSE_POSITIVE") || by("LIKELY_FALSE_POSITIVE");
  const tp = picked.find(r => r.verdict === "LIKELY_VALID") || by("LIKELY_VALID");
  const nmr = picked.find(r => r.verdict === "NEEDS_MANUAL_REVIEW") || by("NEEDS_MANUAL_REVIEW");
  const S = [
    {title: "Demo: what ProofPath does", text: "A code scanner raises alarms, and many are harmless. ProofPath reads the code behind each alarm, traces every route to the flagged line, checks what protects it, and gives one of three answers: False positive, Needs review, or True positive. This demo walks through every part of the app. It never accepts or closes anything for you."},
    {title: "1. Load the data", text: "Load demo data fills the app with practice findings and analyses them. If findings are already loaded, the demo uses those and changes nothing. Use Upload to add your own scan results.", at: "#btn-demo", go: "#/dashboard"},
    {title: "2. The progress bar", text: "Load data, Analyse, Review, Export. The bar shows where you are and moves on as you work.", at: "#journey", go: "#/dashboard"},
    {title: "3. Next best action", text: "This card names the one thing to do now, starting with the findings that need a person most.", at: "#tour-next", go: "#/dashboard"},
    {title: "4. How the findings split", text: "Green is false positive, amber is needs review, red is true positive. Click a card to see its list. The saved-time figure is an estimate.", at: "#tour-verdicts", go: "#/dashboard"},
    {title: "5. The review queue", text: "Findings are ordered by risk: severity combined with how uncertain the evidence is. Click any row to open it.", at: "#view table", go: "#/dashboard"},
    {title: "6. The Findings list", text: "Filter by answer, severity or search text, and sort the list. This is your working to-do list.", at: "#tour-filters", go: "#/workbench"},
  ];
  if (fp) S.push(
    {title: `7. A false positive (${fp.finding_id})`, text: "The scanner flagged this line, but the evidence shows it is safe. The coloured box gives the answer and the reason in plain words.", at: "#tour-verdict", go: `#/finding/${fp.finding_id}`},
    {title: "8. Two scores, no mystery", text: "False-positive confidence shows how strong the case is. Evidence quality shows how good the references are. The marker is the threshold, and the Why? button explains each score.", at: "#tour-verdict", go: `#/finding/${fp.finding_id}`},
    {title: "9. Routes and guards", text: "Every route to the flagged line is listed, with the checks on the way. An identity check alone is never counted as protection on an access problem.", at: "#tour-paths", go: `#/finding/${fp.finding_id}`},
    {title: "10. Score receipts", text: "Every point in a score is listed with where it came from, so the numbers can be checked by hand.", at: "#tour-receipt", go: `#/finding/${fp.finding_id}`});
  if (tp) S.push(
    {title: `11. A true positive (${tp.finding_id})`, text: "Here a real route reaches the flagged line with no protection on it. ProofPath says so and shows the route.", at: "#tour-verdict", go: `#/finding/${tp.finding_id}`},
    {title: "12. Try it", text: "Test a what-if: change one fact and see how the answer would move. This is only a preview and changes nothing.", at: "#tour-tryit", go: `#/finding/${tp.finding_id}`});
  if (nmr) S.push(
    {title: `13. Needs review (${nmr.finding_id})`, text: "Key facts are missing, so ProofPath will not guess. It names what is missing and what would change the answer.", at: "#tour-flip", go: `#/finding/${nmr.finding_id}`});
  S.push(
    {title: "14. Applications", text: "Each application has facts such as owner and internet exposure. Missing facts make verdicts less certain, and this page shows which are missing.", at: "#view", go: "#/apps"},
    {title: "15. Code snapshots", text: "These are the code copies that get checked. Upload a zip of your source here, or add a folder from your computer in the desktop app.", at: "#zip-card", go: "#/repos"},
    {title: "16. Check my code", text: "The quick path for your own data: pick the findings file and the source zip, press one button, and see the result table.", at: "#ck-card", go: "#/check"});
  const last = fp || tp || nmr;
  if (last) S.push({title: "17. Your decision", text: "Type your name, then Accept, Edit or Needs review. An override needs a note of at least 10 characters. Nothing is decided until you press a button.", at: "#tour-review", go: `#/finding/${last.finding_id}`});
  S.push(
    {title: "18. The audit trail", text: "Every action is listed in order. Each entry carries the fingerprint of the one before it, so any edit would show.", at: "#view", go: "#/audit"});
  if (last) S.push({title: "19. Export the evidence", text: "On any finding, download or print a report with the evidence, scores, assumptions and your decision.", at: "#tour-review", go: `#/finding/${last.finding_id}`});
  S.push({title: "That is the whole app", text: "Press Demo again any time. To use your own data, open Check my code."});
  return S;
}
let TOUR_STEPS = TOUR_BASE;
async function startTour(mode = "tour") {
  let rows = [];
  try { rows = await api("/api/findings"); } catch (e) { rows = []; }
  if (mode === "demo" && !rows.length) {
    try { await api("/api/demo", {method: "POST"}); await runAnalysis(); rows = await api("/api/findings"); }
    catch (e) { showError(e.message); return; }
  }
  TOUR_STEPS = mode === "demo" ? demoSteps(rows) : tourSteps(rows);
  tour(0);
}
function tour(step = 0) {
  const t = $("#tour"), s = TOUR_STEPS[step];
  const clear = () => { $$(".tour-spot").forEach(x => x.classList.remove("tour-spot")); document.body.classList.remove("touring"); };
  if (!s) { t.hidden = true; localStorage.setItem("pp-toured", "1"); clear(); return; }
  if (s.go && !location.hash.startsWith(s.go)) { location.hash = s.go; }
  setTimeout(() => {
    clear();
    const el = s.at && $(s.at); if (el) { el.classList.add("tour-spot"); document.body.classList.add("touring"); el.scrollIntoView({block: "center"}); }
    t.innerHTML = `<div class="tour-box" role="dialog" aria-labelledby="tour-h"><div class="small muted">Step ${step + 1} of ${TOUR_STEPS.length}</div>
      <h2 id="tour-h">${esc(s.title)}</h2><p>${esc(s.text)}</p><div class="row-flex">
      ${step ? `<button id="t-back">Back</button>` : ""}<button class="primary" id="t-next">${step === TOUR_STEPS.length - 1 ? "Finish" : "Next"}</button>
      <button class="ghost" id="t-skip">Skip</button></div></div>`;
    t.hidden = false;
    $("#t-next").onclick = () => tour(step + 1); $("#t-skip").onclick = () => tour(TOUR_STEPS.length);
    if ($("#t-back")) $("#t-back").onclick = () => tour(step - 1);
    $("#t-next").focus();
  }, s.go ? 500 : 0);
}
$("#btn-tour").onclick = () => startTour("tour");
$("#btn-demotour").onclick = () => startTour("demo");
window.addEventListener("DOMContentLoaded", () => { if (!localStorage.getItem("pp-toured")) startTour("tour"); });
