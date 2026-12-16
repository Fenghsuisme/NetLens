"use strict";
// NetLens Reviewer Console — talks only to this server's /api/* (same origin).
const $ = s => document.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmtS = s => s == null ? "–" : (s < 60 ? s.toFixed(1) + " s" : Math.floor(s / 60) + " m " + Math.round(s % 60) + " s");
const num = n => (n ?? 0).toLocaleString("en-US");

let token = sessionStorage.getItem("netlens_token") || "";
let status = null, packed = null, current = null, pollT = null;
const recent = [];

async function api(path, opt = {}) {
  opt.headers = Object.assign({}, opt.headers || {}, token ? {Authorization: "Bearer " + token} : {});
  const r = await fetch(path, opt);
  if (r.status === 401) { $("#tokenbox").classList.remove("hidden"); throw new Error("401"); }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
  return r.json();
}
$("#tokengo").onclick = () => { token = $("#tokenin").value.trim(); sessionStorage.setItem("netlens_token", token); $("#tokenbox").classList.add("hidden"); };

// ── views ──
document.querySelectorAll(".tab").forEach(b => b.onclick = () => {
  document.querySelectorAll(".tab").forEach(x => x.classList.toggle("active", x === b));
  $("#view-scan").classList.toggle("hidden", b.dataset.view !== "scan");
  $("#view-ops").classList.toggle("hidden", b.dataset.view !== "ops");
});
document.querySelectorAll(".rtab").forEach(b => b.onclick = () => {
  document.querySelectorAll(".rtab").forEach(x => x.classList.toggle("active", x === b));
  ["code", "fix", "supply", "env"].forEach(k => $("#r-" + k).classList.toggle("hidden", k !== b.dataset.r));
});

// ── pack a folder into a tar (in the browser; only code + manifests) ──
const SKIP_DIR = /(^|\/)(\.git|node_modules|\.venv|venv|__pycache__|dist|build|coverage|\.next|\.nuxt|\.cache|bower_components|\.idea|\.vscode)(\/|$)/;
const CODE_EXT = /\.(py|js|mjs|cjs|jsx|php|java)$/i;
const MANIFEST = /(^|\/)(package\.json|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|requirements[^/]*\.txt|pyproject\.toml|setup\.py|setup\.cfg|Pipfile|Pipfile\.lock|poetry\.lock|composer\.json|composer\.lock|pom\.xml|build\.gradle|\.nvmrc|\.node-version|\.python-version|\.tool-versions|runtime\.txt|Dockerfile|\.php-version)$/;
const MAX_FILE = 2 * 1024 * 1024;

function tarHeader(name, size) {
  const enc = new TextEncoder();
  let nb = enc.encode(name), prefix = new Uint8Array(0);
  if (nb.length > 100) {               // ustar: split into prefix/name at a "/"
    const cut = name.lastIndexOf("/", name.length - 1);
    let i = cut;
    while (i > 0 && (enc.encode(name.slice(i + 1)).length > 100 || enc.encode(name.slice(0, i)).length > 155)) i = name.lastIndexOf("/", i - 1);
    if (i <= 0) return null;
    prefix = enc.encode(name.slice(0, i)); nb = enc.encode(name.slice(i + 1));
  }
  const h = new Uint8Array(512);
  const put = (off, bytes) => h.set(bytes, off);
  const oct = (v, len) => enc.encode(v.toString(8).padStart(len - 1, "0") + "\0");
  put(0, nb); put(100, oct(0o644, 8)); put(108, oct(0, 8)); put(116, oct(0, 8));
  put(124, oct(size, 12)); put(136, oct(Math.floor(Date.now() / 1000), 12));
  put(148, enc.encode("        ")); h[156] = 48; // '0'
  put(257, enc.encode("ustar\0")); put(263, enc.encode("00")); put(345, prefix);
  let sum = 0; for (const b of h) sum += b;
  put(148, enc.encode(sum.toString(8).padStart(6, "0") + "\0 "));
  return h;
}

async function pack(files) {
  const root = (files[0].webkitRelativePath || files[0].name).split("/")[0];
  const parts = []; let kept = 0, code = 0, manifests = 0, bytes = 0, skipped = 0;
  for (const f of files) {
    const p = f.webkitRelativePath || f.name;
    const isCode = CODE_EXT.test(p), isMan = MANIFEST.test(p);
    if (SKIP_DIR.test(p) || !(isCode || isMan) || f.size > MAX_FILE) { skipped++; continue; }
    const rel = p.startsWith(root + "/") ? p.slice(root.length + 1) : p;   // paths relative to the project root
    const h = tarHeader(rel, f.size); if (!h) { skipped++; continue; }
    const data = new Uint8Array(await f.arrayBuffer());
    parts.push(h, data); const pad = (512 - (f.size % 512)) % 512; if (pad) parts.push(new Uint8Array(pad));
    kept++; bytes += f.size; isCode ? code++ : manifests++;
  }
  parts.push(new Uint8Array(1024));
  const blob = new Blob(parts, {type: "application/x-tar"});
  return {root, blob, kept, code, manifests, bytes, skipped, total: files.length};
}

$("#pick").onchange = async e => {
  const files = [...e.target.files]; if (!files.length) return;
  $("#packinfo").classList.remove("hidden"); $("#packinfo").innerHTML = `Packing ${num(files.length)} files…`;
  packed = await pack(files);
  $("#packinfo").innerHTML = `<b>${esc(packed.root)}</b><br>${num(packed.code)} source files + ${num(packed.manifests)} manifests · ${(packed.bytes / 1048576).toFixed(1)} MB<br><span class="fine">${num(packed.skipped)} other files not uploaded</span>`;
  $("#run").disabled = false; $("#sim").disabled = false;
};

async function submit(p, fixN, name) {
  return (await api(`/api/scan?fix=${fixN}&name=${encodeURIComponent(name)}`, {method: "POST", body: p.blob})).job;
}

$("#run").onclick = async () => {
  if (!packed) return;
  $("#run").disabled = true; $("#run").textContent = "Uploading…";
  try {
    const id = await submit(packed, +$("#fixn").value, packed.root);
    recent.unshift({id, name: packed.root, t: new Date()}); drawRecent();
    openJob(id);
  } catch (e) { if (e.message !== "401") alert("Scan failed: " + e.message); }
  $("#run").disabled = false; $("#run").textContent = "Run NetLens";
};

function drawRecent() {
  $("#recent").innerHTML = recent.length ? recent.map(r => `<li data-id="${r.id}"><span>${esc(r.name)}</span><span class="t">${r.t.toLocaleTimeString("en-GB")}</span></li>`).join("") : `<li class="empty">No scans yet</li>`;
  $("#recent").querySelectorAll("li[data-id]").forEach(li => li.onclick = () => openJob(li.dataset.id));
}

// ── job view ──
function openJob(id) {
  current = id; clearTimeout(pollT);
  $("#placeholder").classList.add("hidden"); $("#job").classList.remove("hidden");
  ["code", "fix", "supply", "env"].forEach(k => { $("#r-" + k).innerHTML = ""; $("#c-" + k).textContent = "";
    const el = $("#lane-" + k); el.className = "lane" + (k === "fix" ? " fix" : "") + " waiting";
    el.querySelector(".lstate").textContent = "Waiting"; el.querySelector(".lres").innerHTML = ""; });
  const r = recent.find(x => x.id === id);
  $("#jname").textContent = r ? r.name : id; $("#jstatus").textContent = "Queued"; $("#jwait").textContent = "–"; $("#jtotal").textContent = "–";
  rendered = {};
  poll();
}
let rendered = {};
async function poll() {
  const id = current;
  let j; try { j = await api("/api/jobs/" + id); } catch { pollT = setTimeout(poll, 1000); return; }
  if (id !== current) return;
  renderJob(j);
  if (j.status !== "done" && j.status !== "error") pollT = setTimeout(poll, 400);
}

const STATE_TXT = {waiting: "Waiting", running: "Running", done: "Done", error: "Error", skipped: "Skipped"};
function laneSummary(k, L) {
  const r = L.result || {};
  if (k === "env") { const rt = (r.runtimes || []).filter(x => x.version); return rt.length ? rt.map(x => `${x.language} ${x.version || "?"} · <b>${levelTxt(x.level)}</b>`).join("<br>") : "No runtime pinned"; }
  if (k === "code") { const c = r.counts || {}; return `${num(r.files)} files · ${num(r.loc)} lines<br><b style="color:var(--red)">${c.confirmed || 0} confirmed</b> · ${c.disputed || 0} review · ${num(r.filtered_by_codebert)} suppressed`; }
  if (k === "supply") { const f = r.findings || []; const by = kindCounts(f); return `${num(Object.values(r.packages || {}).reduce((a, b) => a + b, 0))} packages<br><b style="color:var(--red)">${by.malicious + by.typosquat} malicious/typosquat</b> · ${by.vulnerable} with known CVEs<br><span class="fine">${by.had} have had hijacked releases (not the version used)</span>`; }
  if (k === "fix") { const f = r.fixes || []; return f.length ? `${f.length} fixes · avg ${(f.reduce((a, x) => a + x.latency_s, 0) / f.length).toFixed(1)} s each` : "No confirmed findings to fix"; }
  return "";
}
function levelTxt(l) { return {red: "update now", yellow: "update soon", green: "supported", unknown: "unknown"}[l] || l || "–"; }
function kindCounts(f) {
  const c = {malicious: 0, typosquat: 0, vulnerable: 0, had: 0};
  f.forEach(x => { if (x.kind === "had_malicious_versions") c.had++; else if (x.kind in c) c[x.kind]++; });
  return c;
}

function renderJob(j) {
  $("#jname").textContent = j.name || j.job;
  $("#jstatus").textContent = {queued: "Queued", running: "Running", done: "Done", error: "Error"}[j.status] || j.status;
  const now = Date.now() / 1000;
  $("#jwait").textContent = j.started ? fmtS(j.started - j.submitted) : fmtS(now - j.submitted);
  $("#jtotal").textContent = j.total_s != null ? fmtS(j.total_s) : (j.started ? fmtS(now - j.started) : "–");
  for (const k of ["env", "code", "supply", "fix"]) {
    const L = j.lanes[k], el = $("#lane-" + k);
    el.className = "lane" + (k === "fix" ? " fix" : "") + " " + L.state;
    const t = L.elapsed_s != null ? fmtS(L.elapsed_s) : (L.state === "running" && L.t0 ? fmtS(now - L.t0) : "");
    el.querySelector(".lstate").textContent = L.state === "done" ? t : (L.state === "running" ? (t || "…") : STATE_TXT[L.state] || L.state);
    el.querySelector(".lres").innerHTML = L.state === "done" ? laneSummary(k, L) : (L.state === "error" ? esc(L.error) : "");
    if (L.state === "done" && !rendered[k]) { rendered[k] = 1; RENDER[k](L.result, j); }
  }
}

const CAT = {sql_injection: "SQL injection", command_injection: "Command injection", code_injection: "Code injection", code_execution: "Code execution",
  xss: "Cross-site scripting (XSS)", path_traversal: "Path traversal", prototype_pollution: "Prototype pollution", weak_cryptography: "Weak cryptography",
  hardcoded_secret: "Hard-coded secret", deserialization: "Insecure deserialization", ssrf: "Server-side request forgery", csrf: "Cross-site request forgery",
  file_upload: "Unrestricted file upload", open_redirect: "Open redirect", idor: "Insecure direct object reference", broken_access_control: "Broken access control",
  xxe: "XML external entity", ldap_injection: "LDAP injection", nosql_injection: "NoSQL injection"};
const cat = c => CAT[c] || String(c || "").replace(/_/g, " ").replace(/^./, m => m.toUpperCase());
const VERDICT = {confirmed: ["Confirmed", "p-red"], disputed: ["Needs review", "p-amber"], engine_only: ["Rule only", "p-gray"]};
const RENDER = {
  code(r) {
    const c = r.counts || {}, f = r.findings || [];
    $("#c-code").textContent = c.confirmed || 0;
    const total = (c.confirmed || 0) + (c.disputed || 0) + (c.engine_only || 0) + (r.filtered_by_codebert || 0);
    let h = `<div class="funnel">
      <div class="fstep"><div class="n">${num(total)}</div><div class="l">Rule alerts (Semgrep)</div></div>
      <div class="fstep green"><div class="n">${num(r.filtered_by_codebert)}</div><div class="l">Suppressed by CodeBERT<br>(likely false positives)</div></div>
      <div class="fstep red"><div class="n">${num(c.confirmed)}</div><div class="l">Confirmed</div></div>
      <div class="fstep amber"><div class="n">${num(c.disputed)}</div><div class="l">Needs review</div></div>
      <div class="fstep gray"><div class="n">${num(c.engine_only)}</div><div class="l">Rule only</div></div>
      <div class="fstep"><div class="n">${fmtS(r.codebert_s)}</div><div class="l">CodeBERT on ${num(r.functions_to_codebert)} functions</div></div></div>`;
    if (!f.length) h += `<div class="empty-note">No findings.</div>`;
    else h += `<table class="grid"><tr><th>Verdict</th><th>Issue</th><th>CWE</th><th>Location</th><th>CodeBERT</th></tr>` +
      f.slice(0, 300).map((x, i) => `<tr class="click" data-i="${i}"><td><span class="pill ${VERDICT[x.verdict][1]}">${VERDICT[x.verdict][0]}</span></td>
        <td>${esc(cat(x.category_en))}</td><td class="mono">${esc(x.cwe)}</td><td class="mono">${esc(x.file)}:${x.line}</td>
        <td>${x.confidence ? `<span class="bar"><i style="width:${Math.round(x.confidence * 100)}%"></i></span><span class="mono">${x.confidence.toFixed(2)}</span>` : "–"}</td></tr>
        <tr class="hidden" id="snip-${i}"><td colspan="5"><div class="fine" style="margin-bottom:4px">Rule: ${esc(x.rule)}</div><pre class="code">${esc(x.snippet)}</pre></td></tr>`).join("") + `</table>`;
    $("#r-code").innerHTML = h;
    $("#r-code").querySelectorAll("tr.click").forEach(tr => tr.onclick = () => $("#snip-" + tr.dataset.i).classList.toggle("hidden"));
  },
  fix(r, j) {
    const f = (r && r.fixes) || [];
    $("#c-fix").textContent = f.length;
    const src = ((j.lanes.code.result || {}).findings) || [];
    if (!f.length) { $("#r-fix").innerHTML = `<div class="empty-note">No confirmed findings were sent for repair.</div>`; return; }
    $("#r-fix").innerHTML = f.map(x => {
      const o = src.find(s => s.file === x.file && s.line === x.line && s.cwe === x.cwe) || {};
      const [a, b] = diffLines(o.snippet || "", x.fixed_code || "");
      return `<div class="fixcard"><div class="fixhead"><span class="pill p-red">${esc(x.cwe)}</span><b>${esc(cat(o.category_en || x.category))}</b>
        <span class="loc">${esc(x.file)}:${x.line}</span><span class="lat">repair time ${x.latency_s.toFixed(1)} s</span></div>
        <div class="explain">${esc(x.explanation)}</div>
        ${x.fixed_code ? `<div class="diff2"><div><div class="cap">Before</div><pre class="code">${a}</pre></div><div><div class="cap">Suggested fix</div><pre class="code">${b}</pre></div></div>`
          : `<div class="fine">The model did not return a code block for this finding; flagged for human review.</div>`}</div>`;
    }).join("");
  },
  supply(r) {
    const f = r.findings || [], by = kindCounts(f);
    $("#c-supply").textContent = f.length;
    const KIND = {malicious: ["Malicious", "p-red"], typosquat: ["Typosquat", "p-red"], had_malicious_versions: ["Past hijacked release", "p-gray"], vulnerable: ["Known vulnerabilities", "p-blue"]};
    const order = {malicious: 0, typosquat: 1, vulnerable: 2, had_malicious_versions: 3};
    f.sort((a, b) => (order[a.kind] ?? 9) - (order[b.kind] ?? 9));
    let h = `<div class="funnel">
      <div class="fstep"><div class="n">${num(Object.values(r.packages || {}).reduce((a, b) => a + b, 0))}</div><div class="l">Packages checked</div></div>
      <div class="fstep red"><div class="n">${by.malicious + by.typosquat}</div><div class="l">Malicious / typosquat</div></div>
      <div class="fstep gray"><div class="n">${by.had}</div><div class="l">Had hijacked releases<br>(your version is clean)</div></div>
      <div class="fstep"><div class="n" style="color:var(--blue)">${by.vulnerable}</div><div class="l">With known CVEs</div></div></div>`;
    h += f.length ? `<table class="grid"><tr><th>Finding</th><th>Package</th><th>Severity</th><th>Details</th><th>Declared in</th></tr>` + f.slice(0, 300).map(x => {
      const k = KIND[x.kind] || [x.kind, "p-gray"];
      const det = x.kind === "vulnerable" ? `${x.n_vulns} advisories · e.g. ${esc((x.vulns || [])[0]?.cve || (x.vulns || [])[0]?.id)}${x.upgrade_to ? ` · upgrade to <b>${esc(x.upgrade_to)}</b>` : ""}`
        : x.kind === "had_malicious_versions" ? `bad: ${esc((x.bad_versions || []).slice(0, 4).join(", "))} · ${esc((x.osv_ids || []).join(", "))} · this version is not one of them`
        : esc(x.reason || x.similar_to || (x.osv_ids || []).join(", "));
      return `<tr><td><span class="pill ${k[1]}">${k[0]}</span></td><td class="mono">${esc(x.ecosystem)}:${esc(x.package)}@${esc(x.version)}${x.direct ? "" : ' <span class="fine">(transitive)</span>'}</td>
        <td>${esc(x.severity || "")}</td><td>${det}</td><td class="mono">${esc(x.file)}${x.line ? ":" + x.line : ""}</td></tr>`;
    }).join("") + `</table>` : `<div class="empty-note">No supply-chain findings.</div>`;
    $("#r-supply").innerHTML = h;
  },
  env(r) {
    const all = r.runtimes || [], rt = all.filter(x => x.version), none = all.filter(x => !x.version).map(x => x.language);
    $("#c-env").textContent = rt.length;
    const PILL = {red: "p-red", yellow: "p-amber", green: "p-green"};
    $("#r-env").innerHTML = rt.length ? `<div class="envcard">` + rt.map(x => `<div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center"><b style="font-size:18px">${esc(x.language)} ${esc(x.version || "?")}</b><span class="pill ${PILL[x.level] || "p-gray"}">${levelTxt(x.level)}</span></div>
      <table class="kv" style="margin-top:10px">
        <tr><td>Declared</td><td>${esc(x.constraint || "–")}</td></tr>
        <tr><td>Evidence</td><td>${esc((x.evidence || []).join(", "))}</td></tr>
        <tr><td>Release line</td><td>${esc(x.cycle || "–")} · ${x.supported ? "supported" : "unsupported"}</td></tr>
        <tr><td>End of life</td><td>${esc(x.eol || "–")}</td></tr>
        <tr><td>Latest patch</td><td>${esc(x.latest || "–")}</td></tr>
        <tr><td>Known CVEs</td><td>${x.cve_count ?? 0}${(x.kev_cves || []).length ? ` · KEV: ${esc(x.kev_cves.join(", "))}` : ""}</td></tr>
      </table></div>`).join("") + `</div>` + (none.length ? `<p class="fine">Detected without a pinned version: ${esc(none.join(", "))}</p>` : "") : `<div class="empty-note">No runtime version declared in this project.</div>`;
  },
};

const nz = l => l.replace(/\s+/g, "");   // ignore whitespace/indent changes
function diffLines(a, b) {   // line LCS → highlighted before/after
  const A = a.replace(/\s+$/, "").split("\n"), B = b.replace(/\s+$/, "").split("\n");
  const n = A.length, m = B.length;
  if (n * m > 400000) return [esc(a), esc(b)];
  const L = Array.from({length: n + 1}, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = nz(A[i]) === nz(B[j]) ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const keepA = new Set(), keepB = new Set();
  for (let i = 0, j = 0; i < n && j < m;) { if (nz(A[i]) === nz(B[j])) { keepA.add(i++); keepB.add(j++); } else if (L[i + 1][j] >= L[i][j + 1]) i++; else j++; }
  return [A.map((l, i) => keepA.has(i) ? esc(l) || " " : `<span class="del">${esc(l) || " "}</span>`).join("\n"),
          B.map((l, i) => keepB.has(i) ? esc(l) || " " : `<span class="add">${esc(l) || " "}</span>`).join("\n")];
}

// ── status / operations ──
const hist = [];
async function tick() {
  try {
    status = await api("/api/status");
    $("#conn").className = "dot ok";
    renderHeader(); renderOps();
    if (!$("#view-ops").classList.contains("hidden")) renderJobs();
  } catch { $("#conn").className = "dot bad"; }
  setTimeout(tick, 1000);
}
function renderHeader() {
  const c = status.config || {};
  $("#mode").textContent = status.mode === "cloud" ? "Cloud · token required" : "On-prem · 127.0.0.1";
  $("#mode").className = "chip " + (status.mode === "cloud" ? "cloud" : "onprem");
  $("#hw").textContent = c.hardware || "";
  document.querySelectorAll(".ldev").forEach(el => {
    const d = el.dataset.dev;
    el.textContent = d === "cpu" ? `CPU · process pool ${c.cpu_workers}` : d === "codebert" ? `Semgrep: CPU · CodeBERT: ${c.codebert_device}` : (c.llm_devices || []).length ? `${c.llm_model} · ${c.llm_devices.join(" + ")}` : "repair disabled";
  });
  const sel = $("#fixn");
  if (!sel.options.length) { for (let i = 0; i <= (c.fix_per_job || 5); i++) sel.add(new Option(i, i)); sel.value = Math.min(3, c.fix_per_job || 3); }
}
function renderOps() {
  const s = status, c = s.config || {}, L = s.fix_llm || {};
  $("#o-active").textContent = s.jobs.active; $("#o-active-s").textContent = `of ${s.jobs.max_parallel} parallel slots`;
  $("#o-queued").textContent = s.jobs.queued; $("#o-done").textContent = s.jobs.done;
  $("#o-uptime").textContent = "uptime " + fmtS(s.uptime_s);
  $("#o-cpu").textContent = s.cpu_percent != null ? Math.round(s.cpu_percent) + "%" : "–";
  $("#o-cpu-s").textContent = `env · supply · Semgrep · rule checks`;
  $("#o-alloc").innerHTML = [
    ["Deployment", s.mode === "cloud" ? "cloud (token)" : "on-prem"],
    ["CPU process pool", c.cpu_workers + " workers"],
    ["Semgrep per scan", c.semgrep_jobs + " processes"],
    ["Projects in parallel", c.max_jobs],
    ["CodeBERT INT8", c.codebert_device + ` · busy ${fmtS(s.codebert_busy_s)}`],
    ["Repair model", c.llm_model ? `${c.llm_model}` : "off"],
    ["Repair devices", (c.llm_devices || []).join(", ") || "–"],
    ["Generation cap / device", c.llm_max_inflight],
    ["Repairs per project (max)", c.fix_per_job],
    ["Garbled outputs retried", L.retried_garbled ?? 0],
  ].map(([k, v]) => `<tr><td>${k}</td><td>${esc(v)}</td></tr>`).join("");
  const per = L.per_device || {};
  $("#o-dev").innerHTML = Object.entries(per).map(([d, v]) => `<div class="dev"><div class="name">${esc(d)}</div>
    <div class="slots">${Array.from({length: c.llm_max_inflight || 0}, (_, i) => `<span class="slot ${i < v.running ? "on" : ""}"></span>`).join("")}</div>
    <table class="kv"><tr><td>Generating now</td><td>${v.running} / ${c.llm_max_inflight}</td></tr><tr><td>Waiting</td><td>${v.queued}</td></tr>
    <tr><td>Repairs done</td><td>${v.done}</td></tr><tr><td>Busy time</td><td>${fmtS(v.busy_s)}</td></tr></table></div>`).join("") || `<div class="fine">Repair model disabled.</div>`;
  hist.push({a: s.jobs.active, q: s.jobs.queued, r: L.running || 0}); if (hist.length > 180) hist.shift();
  drawChart();
}
function drawChart() {
  const cv = $("#chart"), dpr = devicePixelRatio || 1, w = cv.clientWidth, h = 220;
  if (!w) return;
  cv.width = w * dpr; cv.height = h * dpr; const g = cv.getContext("2d"); g.scale(dpr, dpr);
  const max = Math.max(4, ...hist.map(p => Math.max(p.a, p.q, p.r))) * 1.15;
  g.strokeStyle = "#1c2838"; g.fillStyle = "#5d6e82"; g.font = "11px Consolas"; g.lineWidth = 1;
  for (let i = 0; i <= 4; i++) { const y = 10 + (h - 30) * i / 4; g.beginPath(); g.moveTo(30, y); g.lineTo(w, y); g.stroke(); g.fillText(Math.round(max * (1 - i / 4)), 2, y + 4); }
  const X = i => 30 + (w - 30) * (i + 180 - hist.length) / 179, Y = v => 10 + (h - 30) * (1 - v / max);
  [["a", "#3b9eff"], ["q", "#f2b134"], ["r", "#a98bff"]].forEach(([k, col]) => {
    g.strokeStyle = col; g.lineWidth = 2; g.beginPath(); hist.forEach((p, i) => i ? g.lineTo(X(i), Y(p[k])) : g.moveTo(X(i), Y(p[k]))); g.stroke();
  });
}
async function renderJobs() {
  let js; try { js = await api("/api/jobs"); } catch { return; }
  const now = Date.now() / 1000;
  $("#o-jobs").innerHTML = `<tr><th>Project</th><th>Status</th><th>Lanes (env · code · supply · repair)</th><th>Queue wait</th><th>Total</th><th>Submitted</th></tr>` +
    js.map(j => `<tr><td>${esc(j.name || j.job)}</td><td>${esc(j.status)}</td>
      <td><span class="ldots">${["env", "code", "supply", "fix"].map(k => `<i class="${j.lanes[k]}" title="${k}: ${j.lanes[k]}"></i>`).join("")}</span></td>
      <td class="mono">${j.wait_s != null ? fmtS(j.wait_s) : "–"}</td><td class="mono">${j.total_s != null ? fmtS(j.total_s) : (j.status === "running" ? "…" : "–")}</td>
      <td class="mono">${new Date(j.submitted * 1000).toLocaleTimeString("en-GB")}</td></tr>`).join("");
}

$("#sim").onclick = async () => {
  if (!packed) return;
  const n = +$("#simn").value, f = +$("#simf").value;
  $("#sim").disabled = true; $("#simres").textContent = `Submitting ${n} scans…`;
  const t0 = performance.now();
  try {
    const ids = await Promise.all(Array.from({length: n}, (_, i) => submit(packed, f, `${packed.root} · dev ${i + 1}`)));
    $("#simres").textContent = `${ids.length} scans accepted in ${((performance.now() - t0) / 1000).toFixed(1)} s`;
  } catch (e) { $("#simres").textContent = "Failed: " + e.message; }
  $("#sim").disabled = false;
};

tick();

if (new URLSearchParams(location.search).has("cursor")) {   // recording aid: visible pointer
  const c = document.createElement("div");
  c.style.cssText = "position:fixed;left:0;top:0;width:22px;height:22px;z-index:99;pointer-events:none;transition:transform .05s linear";
  c.innerHTML = '<svg width="22" height="22" viewBox="0 0 22 22"><path d="M2 2 L2 18 L7 13.5 L10.5 20.5 L13 19.3 L9.6 12.4 L16 12.4 Z" fill="#fff" stroke="#000" stroke-width="1.2"/></svg>';
  document.body.appendChild(c);
  addEventListener("mousemove", e => c.style.transform = `translate(${e.clientX - 2}px,${e.clientY - 2}px)`);
}
