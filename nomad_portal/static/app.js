// No inline scripts/styles (CSP). All dynamic text goes through textContent, never innerHTML.
const $ = (id) => document.getElementById(id);
const H = { "X-Requested-With": "nomad", "Content-Type": "application/json" };

function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null) n.append(kid);
  return n;
}

async function api(path, method = "GET", body) {
  const res = await fetch(path, { method, headers: H, body: body ? JSON.stringify(body) : undefined, credentials: "same-origin" });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
  return data;
}

const DEMO_TICKET = `Inbound 911 test call to +1 555 555 0142 was rejected. Carrier reports 404 Not Found.
Call-ID: demo-call-0001@198.51.100.5
CNC: cnc-demo-01 (cluster ccs-demo)
Called number at the carrier: +15555550142. Started a few minutes ago; other DIDs on this CNC work.`;

let config = null;
let current = null; // current case id
let es = null;
let pendingLogin = null; // connector currently shown in the dialog

function statusBadge(status) {
  const map = { ok: "ok", empty: "ok", truncated: "warn", auth_expired: "bad", not_checked: "bad", error: "bad" };
  return el("span", { class: `badge ${map[status] || ""}`, text: status.replace("_", " ") });
}

async function loadConfig() {
  config = await api("/api/config");
  $("mode-badge").textContent = config.mode === "demo" ? "DEMO: synthetic data only" : "LIVE";
  $("mode-badge").className = `badge ${config.mode === "demo" ? "warn" : "bad"}`;
  $("llm-badge").textContent = `agent: ${config.llm}`;
  const ul = $("connectors");
  ul.replaceChildren(...config.connectors.map((c) => el("li", {},
    el("div", { class: "conn" },
      el("div", {}, el("div", { class: "name", text: c.label }), el("div", { class: "desc", text: c.description + (c.verified ? "" : " (unverified)") })),
      c.requires_login
        ? (c.logged_in ? el("button", { text: "Sign out", onclick: () => signOut(c.id) }) : el("button", { text: "Sign in", onclick: () => openLogin(c.id) }))
        : el("span", { class: "badge ok", text: "ready" })))));
  $("planned").replaceChildren(...config.planned.map((p) => el("li", { text: `${p.label}: ${p.status}` })));
  await loadCases();
}

async function loadCases() {
  const list = await api("/api/cases");
  $("cases").replaceChildren(...list.map((c) => el("li", {},
    el("a", { href: "#", text: `${c.key} · ${c.status}${c.confidence != null ? ` · ${c.confidence}%` : ""}`,
      onclick: (e) => { e.preventDefault(); openCase(c.id); } }))));
}

function openLogin(connectorId, fromRun = false) {
  const c = config.connectors.find((x) => x.id === connectorId);
  if (!c) return;
  pendingLogin = { id: connectorId, fromRun };
  $("login-title").textContent = `Sign in to ${c.label}`;
  $("login-hint").textContent = c.login_hint || "";
  $("login-error").textContent = "";
  $("login-fields").replaceChildren(...c.login_fields.map((f) => el("label", {}, f.label,
    el("input", { name: f.name, type: f.secret ? "password" : "text", placeholder: f.secret ? "" : (f.placeholder || ""), autocomplete: f.secret ? "new-password" : "off", required: "" }))));
  $("login-skip").hidden = !fromRun;
  if (!$("login-dialog").open) $("login-dialog").showModal();
  const first = $("login-fields").querySelector("input");
  if (first) first.focus();
}

function closeLogin() {
  pendingLogin = null;
  for (const i of $("login-fields").querySelectorAll("input")) i.value = ""; // do not leave secrets in the DOM
  if ($("login-dialog").open) $("login-dialog").close();
}

async function submitLogin(ev) {
  ev.preventDefault();
  if (!pendingLogin) return;
  const fields = {};
  for (const i of $("login-fields").querySelectorAll("input")) fields[i.name] = i.value;
  $("login-submit").disabled = true;
  try {
    await api(`/api/connectors/${pendingLogin.id}/login`, "POST", { fields });
    closeLogin();
    await loadConfig();
  } catch (e) {
    $("login-error").textContent = e.message;
  } finally {
    for (const i of $("login-fields").querySelectorAll("input[type=password]")) i.value = "";
    $("login-submit").disabled = false;
  }
}

async function signOut(id) { await api(`/api/connectors/${id}/logout`, "POST"); await loadConfig(); }

async function skipLogin() {
  if (!pendingLogin || !current) return;
  const id = pendingLogin.id;
  closeLogin();
  try { await api(`/api/cases/${current}/skip_auth`, "POST", { connector: id }); } catch (e) { $("act-msg").textContent = e.message; }
}

async function startCase() {
  $("start-msg").textContent = "";
  try {
    const c = await api("/api/cases", "POST", { key: $("case-key").value.trim(), ticket_text: $("case-text").value });
    await openCase(c.id);
  } catch (e) { $("start-msg").textContent = e.message; }
}

async function openCase(id) {
  if (es) es.close();
  current = id;
  $("run").hidden = false;
  $("timeline").replaceChildren();
  const c = await api(`/api/cases/${id}`);
  renderCase(c);
  // A running case replays every step over the event stream, so only draw the snapshot for finished cases.
  if (c.status !== "running") for (const s of c.steps) addStep(s);
  if (c.status === "running") {
    es = new EventSource(`/api/cases/${id}/events`);
    es.addEventListener("step", (e) => addStep(JSON.parse(e.data)));
    es.addEventListener("auth", (e) => {
      const { connector } = JSON.parse(e.data);
      if (connector) openLogin(connector, true); else if (pendingLogin?.fromRun) closeLogin();
    });
    es.addEventListener("done", async () => { es.close(); renderCase(await api(`/api/cases/${id}`)); loadCases(); });
    es.onerror = () => { /* the server closes the stream when the run ends */ };
    es.addEventListener("step", async () => renderCase(await api(`/api/cases/${id}`)));
  }
}

function addStep(s) {
  $("timeline").append(el("li", { class: s.kind, text: s.text }));
}

function renderCase(c) {
  $("run-title").textContent = `${c.key}`;
  const b = $("run-status");
  b.textContent = c.status.replace("_", " ");
  b.className = `badge ${c.status === "published" || c.status === "approved" ? "ok" : c.status === "failed" ? "bad" : "warn"}`;
  $("evidence").replaceChildren(...c.evidence.map((e) => el("div", { class: "ev" },
    el("div", { class: "top" }, el("span", { class: "id", text: e.id }), el("span", { text: e.tool }), statusBadge(e.result.status)),
    el("div", { text: e.result.summary }),
    e.result.notes.length ? el("div", { class: "hint", text: e.result.notes.join(" · ") }) : null,
    el("details", {}, el("summary", { text: "Raw result" }), el("pre", { text: JSON.stringify(e.result.data, null, 2) ?? "" })))));
  if (c.error) $("evidence").append(el("p", { class: "msg error", text: c.error }));

  $("report-box").hidden = !c.report;
  if (c.report) {
    const r = c.report;
    const claims = r.claims.map((cl, i) => {
      const adj = r.adjustments.filter((a) => a.claim_index === i && a.reason !== "overall confidence limited by primary claim");
      return el("div", { class: `claim${i === 0 ? " primary" : ""}` },
        el("div", { class: "meta" },
          el("span", { class: "badge", text: i === 0 ? `primary · ${cl.category}` : cl.category }),
          el("meter", { min: "0", max: "100", value: String(cl.confidence), low: "50", high: "79", optimum: "100" }),
          el("b", { text: `${cl.confidence}%` }),
          el("span", { class: "hint", text: cl.evidence.length ? `evidence: ${cl.evidence.join(", ")}` : "no evidence cited" })),
        el("div", { text: cl.text }),
        ...adj.map((a) => el("div", { class: "cap", text: `Automatically reduced from ${a.from}% to ${a.to}%: ${a.reason}` })));
    });
    $("report").replaceChildren(
      el("p", { class: "summary", text: r.summary }),
      el("p", {}, el("b", { text: `Overall confidence ${r.overall_confidence}%` })),
      ...r.problems.map((p) => el("p", { class: "msg error", text: `Problem: ${p}` })),
      ...claims,
      r.next_steps.length ? el("div", {}, el("h3", { text: "Next steps" }), el("ul", {}, ...r.next_steps.map((s) => el("li", { text: s })))) : null);
    $("comment").textContent = c.comment_preview || "";
  }
  $("approve").hidden = c.status !== "awaiting_approval" || (c.report?.problems.length ?? 0) > 0;
  $("publish").hidden = c.status !== "approved";
}

async function act(path) {
  $("act-msg").textContent = "";
  try { const c = await api(`/api/cases/${current}/${path}`, "POST"); renderCase(c); loadCases(); if (c.published_to) $("act-msg").textContent = `Written to data/published/${c.published_to}`; }
  catch (e) { $("act-msg").textContent = e.message; }
}

$("case-text").value = DEMO_TICKET;
$("start").addEventListener("click", startCase);
$("approve").addEventListener("click", () => act("approve"));
$("publish").addEventListener("click", () => act("publish"));
$("login-form").addEventListener("submit", submitLogin);
$("login-cancel").addEventListener("click", closeLogin);
$("login-skip").addEventListener("click", skipLogin);
$("login-dialog").addEventListener("cancel", () => { pendingLogin = null; });
loadConfig().catch((e) => { $("start-msg").textContent = e.message; });
