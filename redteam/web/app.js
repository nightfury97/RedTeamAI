const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const api = async (u, o) => (await fetch(u, o)).json();
const esc = (s) => (s ?? "").replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
function flash(msg) { const f = $("#flash"); f.textContent = msg; f.classList.add("show"); setTimeout(() => f.classList.remove("show"), 2200); }

// ---- tabs ----
$$(".tabs button").forEach(b => b.onclick = () => {
  $$(".tabs button").forEach(x => x.classList.remove("active"));
  b.classList.add("active");
  ["dash", "manage", "agent", "settings", "skills", "scope"].forEach(t => $("#tab-" + t).classList.toggle("hide", t !== b.dataset.tab));
  if (b.dataset.tab === "manage") loadManagement();
  if (b.dataset.tab === "agent") loadAgentMeta();
  if (b.dataset.tab === "settings") loadProviders();
  if (b.dataset.tab === "skills") loadSkills();
  if (b.dataset.tab === "scope") loadScope();
});

// ---- dashboard: setup ----
async function loadMeta() {
  const [targets, mods, provs] = await Promise.all([
    api("/api/targets"), api("/api/modules"), api("/api/providers")]);
  $("#target").innerHTML = targets.map(t =>
    `<option value="${esc(t.name)}" ${t.in_scope ? "" : "disabled"}>${esc(t.name)} — ${esc(t.base_url)}${t.in_scope ? "" : " (ngoài scope)"}</option>`).join("");
  updateScopeHint(targets);
  $("#target").onchange = () => updateScopeHint(targets);

  const byCat = {};
  mods.forEach(m => (byCat[m.category] ??= []).push(m));
  $("#modules").innerHTML = Object.entries(byCat).map(([cat, ms]) =>
    `<div style="font-size:11px;color:var(--muted);margin:6px 0 2px;text-transform:uppercase">${cat}</div>` +
    ms.map(m => `<label><input type="checkbox" value="${m.name}" checked>
      <span>${esc(m.name)}<small>${esc(m.description)}</small></span></label>`).join("")).join("");

  $("#model").innerHTML = `<option value="">— không dùng AI —</option>` +
    provs.models.map(m => `<option value="${esc(m.ref)}" ${m.ready ? "" : "disabled"}>${esc(m.ref)}${m.ready ? "" : " (chưa có key)"}</option>`).join("");
  if (provs.default_model) $("#model").value = provs.default_model;
}
function updateScopeHint(targets) {
  const t = targets.find(x => x.name === $("#target").value);
  $("#scopeHint").textContent = t ? (t.in_scope ? "✓ Trong scope — được phép kiểm thử." : "✗ Ngoài scope — thêm vào config/scope.yaml trước.") : "";
}

$("#startBtn").onclick = async () => {
  const target = $("#target").value;
  const modules = $$("#modules input:checked").map(i => i.value);
  const model_ref = $("#model").value || null;
  if (!target) return flash("Chọn mục tiêu");
  const r = await fetch("/api/runs", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ target, modules, model_ref }) });
  if (!r.ok) { const e = await r.json(); return flash("Lỗi: " + (e.detail || r.status)); }
  const { run_id } = await r.json();
  flash("Đã khởi chạy " + run_id);
  openMonitor(run_id);
  loadRuns();
};

// ---- runs table ----
async function loadRuns() {
  const runs = await api("/api/runs");
  $("#runsTable tbody").innerHTML = runs.map(r => {
    const c = r.counts || {};
    const sev = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].filter(s => c[s]).map(s => `<span class="pill s-${s}">${c[s]} ${s[0]}</span>`).join(" ");
    return `<tr class="run-row" data-id="${r.id}"><td>${new Date(r.started_at * 1000).toLocaleString()}</td>
      <td>${esc(r.target)}</td><td><span class="st ${r.status}">${r.status}</span></td>
      <td>${r.num_findings} ${sev}</td><td>${r.requests_made}</td></tr>`;
  }).join("") || `<tr><td colspan="5" class="muted">Chưa có lần chạy nào.</td></tr>`;
  $$("#runsTable .run-row").forEach(tr => tr.onclick = () => openMonitor(tr.dataset.id));
}

// ---- live monitor ----
let es = null, curRun = null;
async function openMonitor(id) {
  curRun = id;
  $("#monitor").classList.remove("hide");
  $("#mRun").textContent = id;
  $("#reportBtn").href = `/api/runs/${id}/report`;
  $("#mLog").innerHTML = ""; $("#mFindings").innerHTML = "";
  $("#monitor").scrollIntoView({ behavior: "smooth" });
  const data = await api(`/api/runs/${id}`);
  renderRun(data);
  if (es) es.close();
  es = new EventSource(`/api/runs/${id}/events`);
  es.onmessage = (e) => {
    const ev = JSON.parse(e.data);
    if (ev.kind === "_final") { es.close(); refreshRun(id); loadRuns(); return; }
    logEvent(ev);
    if (ev.kind === "finding") refreshRun(id);
  };
  es.onerror = () => { es.close(); refreshRun(id); };
}
async function refreshRun(id) { renderRun(await api(`/api/runs/${id}`)); loadRuns(); }
function renderRun(d) {
  $("#mStatus").className = "st " + d.status; $("#mStatus").textContent = d.status;
  const c = d.counts || {};
  $("#mCounts").innerHTML = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map(s =>
    `<span class="s-${s}" style="padding:3px 10px;border-radius:6px">${c[s] || 0} ${s}</span>`).join(" ") +
    `  ·  ${d.requests_made} requests`;
  if (d.summary && d.summary.ai_summary)
    $("#mCounts").innerHTML += `<div class="muted" style="margin-top:8px">${esc(d.summary.ai_summary)}</div>`;
  const fs = (d.findings || []).slice().sort((a, b) => sevVal(b.severity) - sevVal(a.severity));
  $("#mFindings").innerHTML = fs.map(f => `
    <details><summary><span class="pill s-${f.severity}">${f.severity}</span> ${esc(f.title)}</summary>
      <pre>${esc(f.description)}\n\n${esc(f.evidence)}\n\nFIX: ${esc(f.remediation)}</pre></details>`).join("")
    || `<p class="muted">Chưa có finding.</p>`;
}
function sevVal(s) { return ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"].indexOf(s); }
function logEvent(ev) {
  const el = $("#mLog"); const line = document.createElement("div");
  line.className = "ev " + ev.kind;
  const extra = Object.entries(ev).filter(([k]) => !["t", "kind"].includes(k)).map(([k, v]) => `${k}=${v}`).join(" ");
  line.textContent = `» ${ev.kind} ${extra}`;
  el.appendChild(line); el.scrollTop = el.scrollHeight;
}
$("#stopBtn").onclick = async () => { if (curRun) { await fetch(`/api/runs/${curRun}/stop`, { method: "POST" }); flash("Đang dừng…"); } };

// ---- providers / keys ----
async function loadProviders() {
  const d = await api("/api/providers");
  $("#defModel").innerHTML = d.models.map(m => `<option ${m.ref === d.default_model ? "selected" : ""}>${esc(m.ref)}</option>`).join("") || "<option value=''>(chưa có)</option>";
  $("#provList").innerHTML = d.providers.map(p => `
    <div class="prov"><div class="row">
      <div><b>${esc(p.id)}</b> <span class="muted">(${p.type})</span> ${p.ready ? '<span class="pill s-LOW">ready</span>' : '<span class="pill s-HIGH">no key</span>'}<br>
        <small class="muted">key: ${esc(p.key_status)} · models: ${p.models.map(esc).join(", ") || "—"} ${p.base_url ? "· " + esc(p.base_url) : ""}</small></div>
      <div style="display:flex;gap:6px">
        <button class="ghost" onclick="testProv('${p.id}')">Test</button>
        <button class="ghost" onclick="editProv('${p.id}', ${JSON.stringify(JSON.stringify(p)).replace(/'/g, "&#39;")})">Sửa</button>
        <button class="ghost" onclick="delProv('${p.id}')">Xóa</button>
      </div></div></div>`).join("") || "<p class='muted'>Chưa có provider.</p>";
}
window.editProv = (id, json) => {
  const p = JSON.parse(json);
  $("#pId").value = p.id; $("#pType").value = p.type; $("#pBase").value = p.base_url || "";
  $("#pModels").value = (p.models || []).join(", "); $("#pEnabled").checked = p.enabled; $("#pKey").value = "";
  $("#pKey").placeholder = "để trống = giữ key hiện tại";
  window.scrollTo(0, document.body.scrollHeight);
};
window.delProv = async (id) => { await fetch("/api/providers/" + id, { method: "DELETE" }); flash("Đã xóa"); loadProviders(); };
window.testProv = async (id) => {
  flash("Đang test " + id + "…");
  const r = await api("/api/providers/" + id + "/test", { method: "POST" });
  flash(r.ok ? "✓ " + id + ": " + r.reply : "✗ " + id + ": " + (r.error || "lỗi").slice(0, 80));
};
$("#saveProv").onclick = async () => {
  const body = { id: $("#pId").value.trim(), type: $("#pType").value, api_key: $("#pKey").value,
    base_url: $("#pBase").value.trim(), models: $("#pModels").value.split(",").map(s => s.trim()).filter(Boolean),
    enabled: $("#pEnabled").checked };
  if (!body.id) return flash("Cần ID provider");
  await fetch("/api/providers", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  flash("Đã lưu " + body.id); $("#pId").value = $("#pKey").value = $("#pModels").value = $("#pBase").value = "";
  loadProviders();
};
$("#saveDef").onclick = async () => {
  await fetch("/api/providers/default", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ default_model: $("#defModel").value }) });
  flash("Đã đặt model mặc định"); loadMeta();
};

// ---- skills ----
async function loadSkills(q = "") {
  const items = await api("/api/skills" + (q ? "?q=" + encodeURIComponent(q) : ""));
  if (!q) $("#skillCount").textContent = items.length;
  $("#skillList").innerHTML = items.map(s => `
    <details><summary><b>${esc(s.name)}</b></summary><pre>${esc(s.description)}</pre></details>`).join("");
}
let skillT; $("#skillSearch").oninput = (e) => { clearTimeout(skillT); skillT = setTimeout(() => loadSkills(e.target.value), 250); };

// ---- target management ----
const SEV_LIST = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
async function loadManagement() {
  const d = await api("/api/management");
  const k = d.kpi, s = k.sev;
  const card = (label, val, cls) => `<div class="card" style="padding:12px"><div class="muted" style="font-size:11px;text-transform:uppercase">${label}</div><div style="font-size:26px;font-weight:700;${cls||''}">${val}</div></div>`;
  $("#kpiRow").innerHTML =
    card("Mục tiêu", k.total) +
    card("Đã ủy quyền", `${k.authorized}/${k.total}`, k.authorized < k.total ? "color:var(--high)" : "color:var(--ok)") +
    card("Đã quét", `${k.scanned}/${k.total}`) +
    card("🔴 Rò rỉ PII", k.pii_leaks, k.pii_leaks ? "color:var(--crit)" : "color:var(--ok)") +
    card("Critical", s.CRITICAL || 0, (s.CRITICAL ? "color:var(--crit)" : "")) +
    card("High", s.HIGH || 0, (s.HIGH ? "color:var(--high)" : ""));

  $("#mgTable tbody").innerHTML = d.targets.map(r => {
    const m = r.meta, L = r.latest;
    const res = L ? SEV_LIST.filter(x => (L.counts||{})[x]).map(x => `<span class="pill s-${x}">${L.counts[x]}</span>`).join(" ") + (L.pii_findings ? ` <span class="pill s-CRITICAL">🔴 ${L.pii_findings} PII</span>` : "") : '<span class="muted">—</span>';
    const when = L ? new Date(L.when * 1000).toLocaleString() : '<span class="muted">chưa quét</span>';
    const prOpt = ["P1", "P2", "P3"].map(p => `<option ${m.priority === p ? "selected" : ""}>${p}</option>`).join("");
    const senOpt = ["high", "medium", "low"].map(p => `<option ${m.sensitivity === p ? "selected" : ""}>${p}</option>`).join("");
    const stOpt = ["chưa quét", "đang xử lý", "đã khắc phục", "chấp nhận rủi ro"].map(p => `<option ${m.status === p ? "selected" : ""}>${p}</option>`).join("");
    return `<tr data-name="${esc(r.name)}">
      <td><b>${esc(r.name)}</b><br><span class="muted" style="font-size:11px">${esc(r.base_url)}</span></td>
      <td><select class="mg" data-f="priority" style="padding:4px">${prOpt}</select></td>
      <td><select class="mg" data-f="sensitivity" style="padding:4px">${senOpt}</select></td>
      <td style="text-align:center"><input type="checkbox" class="mg" data-f="authorized" ${m.authorized ? "checked" : ""} style="width:auto"></td>
      <td style="font-size:12px">${when}</td>
      <td>${res}</td>
      <td><select class="mg" data-f="status" style="padding:4px">${stOpt}</select></td>
      <td><input class="mg" data-f="owner" value="${esc(m.owner)}" placeholder="đơn vị" style="padding:4px;width:90px"><br><input class="mg" data-f="deadline" value="${esc(m.deadline)}" placeholder="hạn SLA" style="padding:4px;width:90px;margin-top:3px"></td>
      <td><button class="ghost mg-scan" ${m.authorized ? "" : "disabled title='cần ủy quyền'"}>Quét</button>${L ? `<br><a class="muted" style="font-size:11px" href="#" class="mg-view">xem</a>` : ""}</td>
    </tr>`;
  }).join("") || `<tr><td colspan="9" class="muted">Chưa có mục tiêu. Thêm trong config/targets.yaml.</td></tr>`;

  // Inline edit handlers
  $$("#mgTable .mg").forEach(el => el.onchange = async () => {
    const name = el.closest("tr").dataset.name;
    const f = el.dataset.f;
    const val = el.type === "checkbox" ? el.checked : el.value;
    await fetch(`/api/management/target/${encodeURIComponent(name)}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ [f]: val }) });
    flash("Đã lưu " + name);
    if (f === "authorized") loadManagement();
  });
  $$("#mgTable .mg-scan").forEach(btn => btn.onclick = async () => {
    const name = btn.closest("tr").dataset.name;
    const r = await fetch("/api/runs", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ target: name, modules: [] }) });
    if (!r.ok) { const e = await r.json(); return flash("Lỗi: " + (e.detail || r.status)); }
    const { run_id } = await r.json(); flash("Đang quét " + name);
    $$(".tabs button").forEach(x => x.classList.remove("active"));
    document.querySelector('.tabs button[data-tab="dash"]').classList.add("active");
    ["dash","manage","agent","settings","skills","scope"].forEach(t => $("#tab-"+t).classList.toggle("hide", t!=="dash"));
    openMonitor(run_id); loadRuns();
  });
}
$("#mgRefresh").onclick = loadManagement;

// ---- subdomain enumeration ----
$("#subRun").onclick = async () => {
  const domain = $("#subDomain").value.trim();
  if (!domain) return flash("Nhập domain");
  $("#subResult").innerHTML = '<p class="muted">Đang rà quét crt.sh + DNS…</p>';
  try {
    const d = await api("/api/subdomains", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ domain, bruteforce: $("#subBrute").checked, probe: $("#subProbe").checked }) });
    const rows = d.subdomains.map(s => {
      const scope = s.in_scope ? '<span class="pill s-LOW">trong scope</span>' : '<span class="muted">ngoài scope</span>';
      const alive = s.alive === null ? "" : (s.alive ? `<span class="pill s-LOW">HTTP ${s.http_status}</span>` : '<span class="muted">—</span>');
      const tgt = s.is_target ? '<span class="pill s-INFO">target</span>' : (s.in_scope ? `<button class="ghost sub-add" data-host="${esc(s.host)}" style="padding:3px 8px;font-size:11px">+ target</button>` : "");
      return `<tr><td><b>${esc(s.host)}</b></td><td style="font-size:12px">${esc((s.ips||[]).slice(0,2).join(", "))}</td><td style="font-size:11px">${esc(s.source)}</td><td>${scope}</td><td>${alive}</td><td>${tgt}</td></tr>`;
    }).join("");
    $("#subResult").innerHTML = `<p class="muted" style="font-size:12px">Tìm được <b>${d.count}</b> subdomain phân giải được của ${esc(d.domain)}. Bấm <b>+ target</b> để thêm host trong scope vào danh mục quét.</p>
      <div style="max-height:360px;overflow:auto"><table><thead><tr><th>Subdomain</th><th>IP</th><th>Nguồn</th><th>Scope</th><th>Sống</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
    $$("#subResult .sub-add").forEach(btn => btn.onclick = async () => {
      const r = await fetch("/api/targets/add", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ host: btn.dataset.host }) });
      const j = await r.json();
      if (r.ok && j.ok) { btn.outerHTML = '<span class="pill s-INFO">đã thêm</span>'; flash("Đã thêm target " + j.name); }
      else flash(j.reason || "Lỗi: " + (j.detail || r.status));
    });
  } catch (e) { $("#subResult").innerHTML = '<p class="muted">Lỗi rà quét.</p>'; }
};

// ---- agent mode ----
async function loadAgentMeta() {
  const [targets, provs] = await Promise.all([api("/api/targets"), api("/api/providers")]);
  $("#aTarget").innerHTML = targets.map(t => `<option value="${esc(t.name)}" ${t.in_scope ? "" : "disabled"}>${esc(t.name)} — ${esc(t.base_url)}</option>`).join("");
  const ready = provs.models.filter(m => m.ready);
  $("#aModel").innerHTML = provs.models.map(m => `<option value="${esc(m.ref)}" ${m.ready ? "" : "disabled"}>${esc(m.ref)}${m.ready ? "" : " (chưa có key)"}</option>`).join("");
  if (provs.default_model) $("#aModel").value = provs.default_model;
  $("#aHint").textContent = ready.length ? "" : "⚠ Chưa có model sẵn sàng — nhập API key ở tab Model & Key trước.";
  loadAgentRuns();
}
$("#aStart").onclick = async () => {
  const body = { target: $("#aTarget").value, model_ref: $("#aModel").value,
    max_iterations: +$("#aMaxIter").value, require_confirmation: $("#aConfirm").checked };
  const r = await fetch("/api/agent/runs", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) { const e = await r.json(); return flash("Lỗi: " + (e.detail || r.status)); }
  const { run_id } = await r.json(); flash("Agent chạy: " + run_id); openAgent(run_id); loadAgentRuns();
};
async function loadAgentRuns() {
  const runs = await api("/api/agent/runs");
  $("#aRunsTable tbody").innerHTML = runs.map(r => {
    const c = r.counts || {}; const sev = ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].filter(s=>c[s]).map(s=>`<span class="pill s-${s}">${c[s]}</span>`).join(" ");
    return `<tr class="run-row" data-id="${r.id}"><td>${new Date(r.started_at*1000).toLocaleTimeString()}</td><td>${esc(r.target)}</td><td><span class="st ${r.status==='awaiting_approval'?'running':r.status}">${r.status}</span></td><td>${r.iterations}/${r.max_iterations}</td><td>${r.num_findings} ${sev}</td></tr>`;
  }).join("") || `<tr><td colspan="5" class="muted">Chưa có phiên nào.</td></tr>`;
  $$("#aRunsTable .run-row").forEach(tr => tr.onclick = () => openAgent(tr.dataset.id));
}
let aes = null, aCur = null;
async function openAgent(id) {
  aCur = id; $("#aMonitor").classList.remove("hide"); $("#aRun").textContent = id;
  $("#aReport").href = `/api/agent/runs/${id}/report`; $("#aLog").innerHTML = ""; $("#aFindings").innerHTML = "";
  $("#aMonitor").scrollIntoView({ behavior: "smooth" });
  renderAgent(await api(`/api/agent/runs/${id}`));
  if (aes) aes.close();
  aes = new EventSource(`/api/agent/runs/${id}/events`);
  aes.onmessage = (e) => {
    const ev = JSON.parse(e.data);
    if (ev.kind === "_final") { aes.close(); refreshAgent(id); loadAgentRuns(); return; }
    agentLog(ev);
    if (["observation","approval_required","think","approval_decision"].includes(ev.kind)) refreshAgent(id);
  };
  aes.onerror = () => { aes.close(); refreshAgent(id); };
}
async function refreshAgent(id) { renderAgent(await api(`/api/agent/runs/${id}`)); }
function renderAgent(d) {
  $("#aStatus").className = "st " + (d.status === "awaiting_approval" ? "running" : d.status);
  $("#aStatus").textContent = d.status;
  $("#aIter").textContent = `bước ${d.iterations}/${d.max_iterations}`;
  // Approval panel
  if (d.status === "awaiting_approval" && d.pending) {
    $("#aApproval").classList.remove("hide");
    $("#aApprovalBody").textContent = `Tool: ${d.pending.tool}\nArgs: ${JSON.stringify(d.pending.args, null, 2)}\nLý do: ${d.pending.reason}`;
  } else $("#aApproval").classList.add("hide");
  const fs = (d.findings || []).slice().sort((a,b)=>sevVal(b.severity)-sevVal(a.severity));
  $("#aFindings").innerHTML = fs.map(f => `<details><summary><span class="pill s-${f.severity}">${f.severity}</span> ${esc(f.title)}</summary><pre>${esc(f.description)}\n\n${esc(f.evidence)}</pre></details>`).join("") || `<p class="muted">Chưa có finding.</p>`;
}
function agentLog(ev) {
  const el = $("#aLog"); const line = document.createElement("div"); line.className = "ev " + ev.kind;
  let txt;
  if (ev.kind === "think") txt = `🧠 THINK: ${ev.thought || ""} → ${ev.action}${ev.tool ? " (" + ev.tool + ")" : ""}`;
  else if (ev.kind === "tool_call") txt = `⚙ CALL ${ev.tool} ${ev.args || ""}`;
  else if (ev.kind === "observation") txt = `👁 OBS ${ev.tool}: ${(ev.summary||"").slice(0,160)}`;
  else if (ev.kind === "approval_required") txt = `⚠ CHỜ DUYỆT: ${ev.tool} ${ev.args||""}`;
  else if (ev.kind === "approval_decision") txt = `✓ Quyết định: ${ev.decision}`;
  else txt = `» ${ev.kind}`;
  line.textContent = txt; el.appendChild(line); el.scrollTop = el.scrollHeight;
}
$("#aApprove").onclick = () => approveAgent("approve");
$("#aReject").onclick = () => approveAgent("reject");
async function approveAgent(decision) {
  if (!aCur) return;
  await fetch(`/api/agent/runs/${aCur}/approve`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ decision }) });
  $("#aApproval").classList.add("hide"); flash(decision === "approve" ? "Đã duyệt" : "Đã từ chối");
}
$("#aStop").onclick = async () => { if (aCur) { await fetch(`/api/agent/runs/${aCur}/stop`, { method: "POST" }); flash("Đang dừng agent…"); } };

// ---- scope ----
async function loadScope() { const d = await api("/api/scope"); $("#scopeBox").textContent = d.description; }
$("#reloadScope").onclick = async () => { const r = await api("/api/scope/reload", { method: "POST" }); flash("Reload: " + r.rules + " rules"); loadScope(); loadMeta(); };

// ---- boot ----
loadMeta(); loadRuns(); setInterval(loadRuns, 5000);
