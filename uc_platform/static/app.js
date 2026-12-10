"use strict";
// UC Intelligence Platform front end. All data is rendered with textContent; no HTML from the server is injected.

const $ = (s) => document.querySelector(s);
const SVG_NS = "http://www.w3.org/2000/svg";
const ICONS = {
  search: "M11 4a7 7 0 1 1 0 14 7 7 0 0 1 0-14zm9 16-4.3-4.3",
  gear: "M12 9a3 3 0 1 1 0 6 3 3 0 0 1 0-6zm7.4 3a7.4 7.4 0 0 0-.1-1.2l2-1.6-2-3.4-2.4 1a7.6 7.6 0 0 0-2-1.2L14.5 3h-4l-.4 2.6a7.6 7.6 0 0 0-2 1.2l-2.4-1-2 3.4 2 1.6a7.4 7.4 0 0 0 0 2.4l-2 1.6 2 3.4 2.4-1a7.6 7.6 0 0 0 2 1.2l.4 2.6h4l.4-2.6a7.6 7.6 0 0 0 2-1.2l2.4 1 2-3.4-2-1.6c.1-.4.1-.8.1-1.2z",
  check: "M5 12.5l4.5 4.5L19 7.5",
  sliders: "M4 6h9m4 0h3M4 12h3m4 0h9M4 18h11m4 0h1M15 4v4M9 10v4M17 16v4",
};
const STATE_LABEL = { completed: "Completed", running: "Running", pending: "Pending", not_run: "Not run" };

function icon(name) {
  const s = document.createElementNS(SVG_NS, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("fill", "none");
  s.setAttribute("stroke", "currentColor");
  s.setAttribute("stroke-width", "2");
  s.setAttribute("stroke-linecap", "round");
  s.setAttribute("stroke-linejoin", "round");
  const p = document.createElementNS(SVG_NS, "path");
  p.setAttribute("d", ICONS[name] || ICONS.search);
  s.appendChild(p);
  return s;
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

async function api(path, opts = {}) {
  const r = await fetch(path, {
    ...opts,
    headers: { "content-type": "application/json", "x-requested-with": "uc", ...(opts.headers || {}) },
  });
  const body = r.headers.get("content-type")?.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error(body?.detail || body || `HTTP ${r.status}`);
  return body;
}

let platform = null;
let source = null;
let currentRun = null;
let currentModule = "nomad";

function renderNav() {
  const ul = $("#modules");
  ul.replaceChildren();
  for (const m of platform.modules) {
    const b = el("button", m.id === currentModule ? "active" : "");
    b.appendChild(icon(m.icon));
    const t = el("span", "", m.name);
    t.appendChild(el("span", "sub", m.kind === "tool" ? "Tool" : `${m.agent} agent`));
    b.appendChild(t);
    b.addEventListener("click", () => selectModule(m.id));
    const li = el("li");
    li.appendChild(b);
    ul.appendChild(li);
  }
}

function selectModule(id) {
  currentModule = id;
  history.replaceState(null, "", id === "nomad" ? location.pathname : `#${id}`);
  $("#panel-nomad").classList.toggle("hidden", id !== "nomad");
  $("#panel-dialplan").classList.toggle("hidden", id !== "dialplan");
  $("#recent-box").classList.toggle("hidden", id !== "nomad");
  $("#main").classList.toggle("wide", id === "dialplan");
  renderNav();
  if (id === "dialplan") loadPlatform();  // re-checks whether Dialplan Manager is up
}

// The frame only works when this page and Dialplan Manager share a host name: its session cookie is SameSite=Strict
// and it only answers to the name it was started with (localhost).
function renderDialplan(m) {
  const st = m.status;
  const badge = $("#dialplan-badge");
  badge.className = `badge ${st.state}`;
  badge.textContent = st.label;
  badge.title = st.detail;
  $("#dialplan-sub").textContent = m.description;
  $("#dialplan-open").href = m.url;

  const msg = $("#dialplan-msg");
  msg.replaceChildren();
  const here = new URL(location.href);
  const wanted = new URL(m.url).hostname;
  let blocked = false;
  if (st.state !== "online") {
    blocked = true;
    msg.textContent = `${st.detail} Then click Dialplan Manager again.`;
  } else if (wanted !== here.hostname) {
    blocked = true;
    here.hostname = wanted;
    here.hash = "#dialplan";
    msg.append("Sign-in inside this page only works when the dashboard is opened as ");
    const a = el("a", "", here.toString());
    a.href = here.toString();
    msg.append(a, '. Or use "Open in new tab".');
  }
  msg.classList.toggle("hidden", !blocked);

  const frame = $("#dialplan-frame");
  const show = !blocked && currentModule === "dialplan";
  frame.classList.toggle("hidden", !show);
  if (show && frame.getAttribute("src") !== m.url) frame.src = m.url;
}

async function loadPlatform() {
  platform = await api("/api/platform");
  renderNav();
  const nomad = platform.modules.find((m) => m.id === "nomad");
  const st = nomad.status;
  const badge = $("#status-badge");
  badge.className = `badge ${st.state}`;
  badge.textContent = st.label;
  badge.title = st.detail;
  $("#module-sub").textContent = `${nomad.agent} agent · ${nomad.description}`;
  const dialplan = platform.modules.find((m) => m.id === "dialplan");
  if (dialplan) renderDialplan(dialplan);
}

async function loadRecent() {
  const list = await api("/api/nomad/runs");
  const ul = $("#recent");
  ul.replaceChildren();
  if (!list.length) ul.appendChild(el("li", "muted small", "None yet"));
  $("#clear-recent").classList.toggle("hidden", !list.some((r) => r.status !== "running"));
  for (const r of list.slice(0, 15)) {
    const b = el("button", currentRun && currentRun.id === r.id ? "active" : "");
    const name = el("span", "r-name", r.key + (r.runner === "demo" ? " (demo)" : ""));
    name.appendChild(el("span", "sub", shortTime(r.created_at)));
    b.appendChild(name);
    const conf = r.confidence !== null && r.confidence !== undefined ? `${r.confidence}%` : r.status;
    b.appendChild(el("span", `pill ${r.status === "done" ? "ok" : r.status}`, conf));
    b.addEventListener("click", () => openRun(r.id));
    const li = el("li", "r-item");
    li.appendChild(b);
    if (r.status !== "running") {
      const x = el("button", "r-del", "×");
      x.type = "button";
      x.title = "Delete from history";
      x.setAttribute("aria-label", `Delete ${r.key} run from history`);
      x.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        await api(`/api/nomad/runs/${encodeURIComponent(r.id)}`, { method: "DELETE" });
        loadRecent();
      });
      li.appendChild(x);
    }
    ul.appendChild(li);
  }
}

function shortTime(iso) {
  const d = new Date(iso);
  return isNaN(d) ? "" : d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

async function clearRecent() {
  if (!confirm("Delete all finished investigations from this list? Saved case reports are kept.")) return;
  await api("/api/nomad/runs", { method: "DELETE" });
  loadRecent();
}

function setBusy(busy) {
  $("#go").disabled = busy;
  $("#stop").classList.toggle("hidden", !busy);
  $("#case-key").disabled = busy;
}

async function openRun(id) {
  if (source) source.close();
  const run = await api(`/api/nomad/runs/${encodeURIComponent(id)}`);
  render(run);
  if (run.status === "running") follow(id);
}

function follow(id) {
  if (source) source.close();
  source = new EventSource(`/api/nomad/runs/${encodeURIComponent(id)}/events`);
  source.addEventListener("run", (e) => render(JSON.parse(e.data)));
  source.addEventListener("end", async () => {
    source.close(); source = null; loadRecent();
    try {
      const run = await api(`/api/nomad/runs/${encodeURIComponent(id)}`);
      render(run);
      if (run.status !== "cancelled" && (run.access_issues || []).length) openAccess(run);
    } catch { /* keep the last state */ }
  });
  source.onerror = () => { /* the browser retries; render() keeps the last state */ };
}

function render(run) {
  currentRun = run;
  const running = run.status === "running";
  setBusy(running);
  $("#exec").classList.remove("hidden");
  $("#exec-count").textContent = `${run.steps_done}/${run.steps_total} steps`;
  $("#progress-bar").style.width = `${Math.round((100 * run.steps_done) / run.steps_total)}%`;
  const when = new Date(run.created_at).toLocaleString();
  const tail = running ? "running" : run.status;
  $("#exec-sub").textContent = `${run.key} · started ${when} · ${tail}`;
  $("#demo-banner").classList.toggle("hidden", run.runner !== "demo");
  const nomadRunning = run.phases.some((p) => p.calls.some((c) => c.status === "running" && c.tool.startsWith("mcp__nomad__")));
  $("#login-hint").classList.toggle("hidden", !nomadRunning);
  $("#access-open").classList.toggle("hidden", running || !(run.access_issues || []).length);

  const ol = $("#steps");
  ol.replaceChildren();
  for (const p of run.phases) {
    const li = el("li", `step ${p.state}`);
    const dot = el("span", "dot");
    if (p.state === "completed") dot.appendChild(icon("check"));
    li.appendChild(dot);
    const body = el("div");
    body.appendChild(el("div", "step-title", p.title));
    body.appendChild(el("div", "step-desc", p.desc));
    if (p.calls.length) {
      const cl = el("ul", "calls");
      for (const c of p.calls) {
        const row = el("li");
        if (c.evidence_id) row.appendChild(el("span", "eid", c.evidence_id));
        row.appendChild(el("span", "name", c.label));
        row.appendChild(el("span", `pill ${c.status}`, c.status.replace("_", " ")));
        if (c.summary) row.appendChild(el("span", "", c.summary));
        cl.appendChild(row);
      }
      body.appendChild(cl);
    }
    li.appendChild(body);
    li.appendChild(el("span", `pill ${p.state}`, STATE_LABEL[p.state] || p.state));
    ol.appendChild(li);
  }

  const notes = run.notes || [];
  $("#notes-box").classList.toggle("hidden", !notes.length);
  const nl = $("#notes");
  nl.replaceChildren(...notes.map((n) => el("li", "", n)));

  renderFindings(run);
}

function list(sel, items) {
  const box = $(sel);
  box.classList.toggle("hidden", !items.length);
  box.querySelector("ul").replaceChildren(...items.map((t) => el("li", "", t)));
}

function renderFindings(run) {
  const f = run.findings;
  const show = f || run.answer || run.error || run.evidence.length;
  $("#findings").classList.toggle("hidden", !show);
  if (!show) return;

  const conf = $("#confidence");
  conf.classList.toggle("hidden", !f);
  if (f) {
    const n = f.overall_confidence;
    $("#conf-num").textContent = `${n}%`;
    conf.className = `confidence ${n >= 75 ? "hi" : n >= 50 ? "mid" : "lo"}`;
  }
  $("#find-summary").textContent = f ? f.summary : run.status === "running" ? "Investigation in progress…" : "";

  const claims = $("#claims");
  claims.replaceChildren();
  const adj = (f && f.adjustments) || [];
  ((f && f.claims) || []).forEach((c, i) => {
    const box = el("div", "claim");
    const head = el("div", "claim-head");
    head.appendChild(el("span", "claim-text", (i === 0 ? "Root cause: " : "") + c.text));
    head.appendChild(el("span", "pill", `${c.confidence}%`));
    box.appendChild(head);
    const meta = el("div", "meta");
    meta.appendChild(el("span", "", c.category.replace("_", " ")));
    for (const e of c.evidence || []) meta.appendChild(el("span", "eid", e));
    box.appendChild(meta);
    for (const a of adj.filter((x) => x.claim_index === i)) {
      box.appendChild(el("div", "adj", `Capped ${a.from}% → ${a.to}%: ${a.reason}`));
    }
    claims.appendChild(box);
  });
  for (const p of (f && f.problems) || []) claims.appendChild(el("p", "msg bad", p));

  list("#not-checked", (f && f.not_checked_sources) || run.evidence.filter((e) => ["not_checked", "auth_expired", "error"].includes(e.status)).map((e) => `${e.id} ${e.label}: ${e.summary}`));
  list("#next-steps", (f && f.next_steps) || []);

  const ev = $("#evidence");
  ev.classList.toggle("hidden", !run.evidence.length);
  const chips = ev.querySelector(".chips");
  chips.replaceChildren();
  for (const e of run.evidence) {
    const chip = el("span", `chip ${e.status}`);
    chip.appendChild(el("span", "eid", e.id));
    chip.appendChild(el("span", "", e.label));
    chip.title = `${e.status}: ${e.summary}`;
    chips.appendChild(chip);
  }

  const ans = $("#answer");
  ans.classList.toggle("hidden", !run.answer);
  if (run.answer) ans.querySelector(".md").replaceChildren(markdown(run.answer));

  const err = $("#run-error");
  err.classList.toggle("hidden", !run.error);
  err.textContent = run.error || "";
}

// Minimal, safe markdown: headings, bullets, paragraphs, **bold**, `code`. Everything goes through textContent.
function inline(text) {
  const frag = document.createDocumentFragment();
  for (const part of text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g)) {
    if (!part) continue;
    if (part.startsWith("**") && part.endsWith("**")) frag.appendChild(el("strong", "", part.slice(2, -2)));
    else if (part.startsWith("`") && part.endsWith("`")) frag.appendChild(el("code", "", part.slice(1, -1)));
    else frag.appendChild(document.createTextNode(part));
  }
  return frag;
}

function markdown(src) {
  const root = document.createDocumentFragment();
  let ul = null;
  for (const raw of src.split(/\r?\n/)) {
    const line = raw.trimEnd();
    const h = line.match(/^#{1,6}\s+(.*)$/);
    const b = line.match(/^\s*[-*]\s+(.*)$/);
    if (b) {
      if (!ul) { ul = el("ul"); root.appendChild(ul); }
      const li = el("li");
      li.appendChild(inline(b[1]));
      ul.appendChild(li);
      continue;
    }
    ul = null;
    if (h) { const x = el("h4"); x.appendChild(inline(h[1])); root.appendChild(x); }
    else if (line.trim()) { const p = el("p"); p.appendChild(inline(line)); root.appendChild(p); }
  }
  return root;
}

async function investigate(ev) {
  ev.preventDefault();
  const msg = $("#form-msg");
  msg.className = "msg";
  msg.textContent = "";
  try {
    const run = await api("/api/nomad/runs", {
      method: "POST",
      body: JSON.stringify({ key: $("#case-key").value, ticket_text: $("#ticket-text").value }),
    });
    render(run);
    follow(run.id);
    loadRecent();
  } catch (e) {
    msg.className = "msg bad";
    msg.textContent = e.message;
  }
}

async function stop() {
  if (!currentRun) return;
  try { await api(`/api/nomad/runs/${encodeURIComponent(currentRun.id)}/cancel`, { method: "POST" }); }
  catch (e) { $("#form-msg").textContent = e.message; }
}

// --- access problems: denied tools, sign-ins, expired logins -----------------------------------

const CONNECTOR_SETTINGS = "https://claude.ai/settings/connectors";

function accessItem(issue, needsTicket) {
  const li = el("li");
  const title = el("div", "a-title");
  title.appendChild(el("span", `pill ${issue.kind === "tool_denied" ? "denied" : "auth_expired"}`,
    { tool_denied: "denied", jira_signin: "sign in", system_login: "login", aws_login: "AWS SSO", mcp_offline: "offline" }[issue.kind] || issue.kind));
  title.appendChild(el("span", "", issue.label));
  li.appendChild(title);
  li.appendChild(el("p", "a-detail", issue.detail));
  const action = el("div", "a-action");
  if (issue.kind === "tool_denied" && issue.read_only) {
    const label = el("label");
    const box = el("input");
    box.type = "checkbox";
    box.checked = true;
    box.dataset.tool = issue.tool;
    label.append(box, el("span", "", "Allow this read-only tool for the retry"));
    action.appendChild(label);
    action.appendChild(el("code", "", issue.tool));
  } else if (issue.kind === "tool_denied") {
    action.textContent = "This tool can change data, so it cannot be allowed from the dashboard.";
  } else if (issue.kind === "jira_signin") {
    const a = el("a", "", "Open the claude.ai connector settings");
    a.href = CONNECTOR_SETTINGS;
    a.target = "_blank";
    a.rel = "noopener";
    action.append(a, el("span", "", " and connect Jira, or run "), el("code", "", "claude"),
      el("span", "", " in a terminal, type "), el("code", "", "/mcp"), el("span", "", " and sign Jira in. Then retry."));
  } else if (issue.kind === "aws_login") {
    const cmd = `saml2aws login -a ${issue.aws_profile || "carbyne-gov"}`;
    const code = el("code", "", cmd);
    const copy = el("button", "ghost small", "Copy");
    copy.type = "button";
    copy.addEventListener("click", async () => { await navigator.clipboard.writeText(cmd); copy.textContent = "Copied"; });
    action.append(el("span", "", "AWS uses your SSO. Run this in a terminal and finish the sign-in and MFA, then retry: "), code, copy);
  } else if (issue.kind === "system_login") {
    action.append(el("span", "", "Retry opens the login pop-up again (VPN on). Tick \"Remember\" so it is not asked again. "));
    if (issue.system && issue.system !== "cloudwatch") {
      const none = el("button", "ghost small", "I don't have an account");
      none.type = "button";
      none.addEventListener("click", async () => {
        await api(`/api/nomad/no-account/${encodeURIComponent(issue.system)}`, { method: "POST" });
        none.disabled = true;
        none.textContent = "Will be skipped (Settings → Ask again)";
      });
      action.appendChild(none);
    }
  } else if (issue.kind === "mcp_offline") {
    action.textContent = "Check Settings → Readiness, then retry.";
  }
  li.appendChild(action);
  if (issue.kind === "jira_signin" || (issue.kind === "tool_denied" && issue.jira)) needsTicket.value = true;
  return li;
}

function openAccess(run) {
  const issues = run.access_issues || [];
  if (!issues.length) return;
  const needsTicket = { value: false };
  $("#access-sub").textContent = `${run.key}: ${issues.length === 1 ? "one source" : issues.length + " sources"} could not be reached. Fix it below and retry.`;
  $("#access-list").replaceChildren(...issues.map((i) => accessItem(i, needsTicket)));
  $("#access-ticket").classList.toggle("hidden", !needsTicket.value && !run.ticket_pasted);
  $("#access-ticket-text").value = $("#ticket-text").value;
  $("#access-msg").className = "msg";
  $("#access-msg").textContent = run.ticket_pasted ? "This run used pasted ticket text; it is filled in again below." : "";
  $("#access").dataset.run = run.id;
  if (!$("#access").open) $("#access").showModal();
}

async function retryAccess(ev) {
  if (ev.submitter?.value !== "retry") return;
  ev.preventDefault();
  const rid = $("#access").dataset.run;
  const allow = [...document.querySelectorAll("#access-list input[type=checkbox]:checked")].map((b) => b.dataset.tool);
  const ticket = $("#access-ticket").classList.contains("hidden") ? "" : $("#access-ticket-text").value;
  try {
    const run = await api(`/api/nomad/runs/${encodeURIComponent(rid)}/retry`, {
      method: "POST", body: JSON.stringify({ allow_tools: allow, ticket_text: ticket }),
    });
    $("#access").close();
    if (ticket) $("#ticket-text").value = ticket;
    render(run);
    follow(run.id);
    loadRecent();
  } catch (e) {
    $("#access-msg").className = "msg bad";
    $("#access-msg").textContent = e.message;
  }
}

function openSettings() {
  const s = platform.settings;
  for (const r of document.querySelectorAll("input[name=runner]")) r.checked = r.value === s.runner;
  $("#model").value = s.model || "";
  const st = platform.modules.find((m) => m.id === "nomad").status;
  const names = { claude_cli: "Claude Code CLI on PATH", mcp_config: "nomad MCP config (.mcp.json)", inventory: "Host inventory (config/inventory)" };
  $("#checks").replaceChildren(...Object.entries(st.checks).map(([k, v]) => el("li", v ? "yes" : "no", names[k] || k)));
  $("#mcp-path").textContent = `MCP config: ${s.mcp_config}`;
  renderNoAccount(s.no_account || []);
  renderSaved(s.saved_logins || []);
  $("#settings").showModal();
}

const SYSTEM_NAMES = { ccs_db: "CCS DB", sbc: "AudioCodes SBC", homer: "Homer", voipmonitor: "VoIPMonitor" };

function renderSaved(rows) {
  platform.settings.saved_logins = rows;
  $("#saved-empty").classList.toggle("hidden", rows.length > 0);
  $("#saved-logins").replaceChildren(...rows.map((r) => {
    const where = r.scope === "*" ? "" : ` (${r.scope})`;
    const li = el("li", "yes", `${SYSTEM_NAMES[r.system] || r.system}${where}: stored in Windows Credential Manager. `);
    const b = el("button", "ghost small", "Forget");
    b.type = "button";
    b.addEventListener("click", async () => {
      const res = await api(`/api/nomad/saved-logins/${encodeURIComponent(r.system)}/${encodeURIComponent(r.scope)}`, { method: "DELETE" });
      renderSaved(res.saved_logins);
    });
    li.appendChild(b);
    return li;
  }));
}

function renderNoAccount(systems) {
  platform.settings.no_account = systems;
  $("#no-account-empty").classList.toggle("hidden", systems.length > 0);
  $("#no-account").replaceChildren(...systems.map((sys) => {
    const li = el("li", "no", `${SYSTEM_NAMES[sys] || sys}: skipped in every run (not checked). `);
    const b = el("button", "ghost small", "Ask again");
    b.type = "button";
    b.addEventListener("click", async () => {
      const r = await api(`/api/nomad/no-account/${encodeURIComponent(sys)}`, { method: "DELETE" });
      renderNoAccount(r.no_account);
    });
    li.appendChild(b);
    return li;
  }));
}

async function saveSettings(ev) {
  if (ev.submitter?.value !== "save") return;
  const runner = document.querySelector("input[name=runner]:checked")?.value;
  await api("/api/settings", { method: "POST", body: JSON.stringify({ runner, model: $("#model").value.trim() }) });
  await loadPlatform();
}

document.addEventListener("DOMContentLoaded", async () => {
  $("#open-settings").appendChild(icon("gear"));
  $("#open-settings").addEventListener("click", openSettings);
  $("#settings-form").addEventListener("submit", saveSettings);
  $("#investigate").addEventListener("submit", investigate);
  $("#stop").addEventListener("click", stop);
  $("#clear-recent").addEventListener("click", clearRecent);
  $("#access-form").addEventListener("submit", retryAccess);
  $("#access-open").addEventListener("click", () => currentRun && openAccess(currentRun));
  await loadPlatform();
  const wanted = location.hash.slice(1);
  if (wanted !== "nomad" && platform.modules.some((m) => m.id === wanted)) selectModule(wanted);
  await loadRecent();
  const runs = await api("/api/nomad/runs");
  const live = runs.find((r) => r.status === "running");
  if (live) openRun(live.id);
});
