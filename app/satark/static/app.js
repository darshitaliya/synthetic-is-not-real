// Satark frontend. All page text from the server is inserted with textContent (never innerHTML),
// so a message cannot inject markup or scripts.
"use strict";
const $ = (id) => document.getElementById(id);
const state = { mode: "login", filter: "all", me: null, current: null };

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", credentials: "same-origin", headers: { "X-Requested-With": "satark" } };
  if (opts.body !== undefined) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(opts.body); }
  const res = await fetch(path, init);
  let data = {};
  try { data = await res.json(); } catch (_) { /* empty body */ }
  if (res.status === 401 && !path.startsWith("/api/auth")) { state.me = null; go("auth"); }
  if (!res.ok) {
    const d = data.detail;
    throw new Error(typeof d === "string" ? d : Array.isArray(d) ? "Please check the form." : "Something went wrong.");
  }
  return data;
}

function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
function when(ts) { return new Date(ts * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }); }

function show(view) {
  document.querySelectorAll(".view").forEach((v) => { v.hidden = v.id !== "view-" + view; });
  $("nav").hidden = view === "auth";
  document.querySelectorAll("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.v === view));
}
function go(view) { if (location.hash !== "#" + view) location.hash = view; else route(); }

async function route() {
  const [view, id] = (location.hash.slice(1) || "inbox").split("/");
  if (!state.me) {
    try { state.me = await api("/api/me"); } catch (_) { show("auth"); return; }
  }
  if (view === "detail" && id) return openDetail(id);
  if (view === "model") return openModel();
  if (view === "settings") return openSettings();
  return openInbox();
}

// ---------- auth ----------
function setMode(mode) {
  state.mode = mode;
  $("tab-login").classList.toggle("active", mode === "login");
  $("tab-register").classList.toggle("active", mode === "register");
  $("row-name").hidden = $("pw-help").hidden = mode === "login";
  $("btn-auth").textContent = mode === "login" ? "Log in" : "Create account";
  $("in-password").autocomplete = mode === "login" ? "current-password" : "new-password";
  $("auth-error").textContent = "";
}
$("tab-login").addEventListener("click", () => setMode("login"));
$("tab-register").addEventListener("click", () => setMode("register"));
$("form-auth").addEventListener("submit", async (e) => {
  e.preventDefault();
  const body = { email: $("in-email").value.trim(), password: $("in-password").value };
  if (state.mode === "register") body.name = $("in-name").value.trim();
  $("btn-auth").disabled = true;
  try {
    await api(state.mode === "login" ? "/api/auth/login" : "/api/auth/register", { method: "POST", body });
    $("in-password").value = "";
    state.me = await api("/api/me");
    go("inbox");
  } catch (err) { $("auth-error").textContent = err.message; }
  finally { $("btn-auth").disabled = false; }
});

// ---------- inbox ----------
function badge(m) {
  const b = el("span", m.is_scam ? "badge warn" : "badge safe", m.is_scam ? "Likely scam · " + (m.scam_type || "other") : "No warning");
  return b;
}
async function openInbox() {
  show("inbox");
  $("hello").textContent = state.me ? "Hi, " + state.me.name : "";
  try {
    const info = await api("/api/model");
    $("engine-line").textContent = info.engine === "model" ? "Using the trained model" : "Demo rules (no trained model loaded)";
  } catch (_) { /* ignore */ }
  const data = await api("/api/messages?filter=" + encodeURIComponent(state.filter));
  ["all", "warn", "safe"].forEach((k) => { $("c-" + k).textContent = data.counts[k]; });
  const list = $("list"); list.replaceChildren();
  data.items.forEach((m) => {
    const li = el("li"); const a = el("a", "card item"); a.href = "#detail/" + m.id;
    const row = el("div", "row"); row.append(el("b", null, m.sender), el("span", "small muted", when(m.created_at)));
    a.append(row, el("p", "text", m.text), badge(m)); li.append(a); list.append(li);
  });
  $("empty").hidden = data.items.length > 0;
}
document.querySelectorAll("#filters .chip").forEach((b) => b.addEventListener("click", () => {
  state.filter = b.dataset.f;
  document.querySelectorAll("#filters .chip").forEach((x) => x.classList.toggle("active", x === b));
  openInbox();
}));
$("form-check").addEventListener("submit", async (e) => {
  e.preventDefault(); $("check-error").textContent = "";
  try {
    const m = await api("/api/messages/check", { method: "POST", body: { sender: $("in-sender").value, text: $("in-text").value } });
    $("in-text").value = ""; $("in-sender").value = "";
    if (m.id) go("detail/" + m.id); else { state.current = m; renderDetail(m); show("detail"); }
  } catch (err) { $("check-error").textContent = err.message; }
});

// ---------- detail ----------
function highlighted(text, cues) {
  const spans = [];
  cues.forEach((c) => (c.spans || []).forEach(([s, t]) => spans.push([s, t])));
  spans.sort((a, b) => a[0] - b[0]);
  const frag = document.createDocumentFragment(); let pos = 0;
  spans.forEach(([s, t]) => { if (s < pos) return; frag.append(text.slice(pos, s)); frag.append(el("mark", null, text.slice(s, t))); pos = t; });
  frag.append(text.slice(pos)); return frag;
}
function renderDetail(m) {
  state.current = m;
  $("d-sender").textContent = m.sender; $("d-time").textContent = when(m.created_at);
  $("d-text").replaceChildren(highlighted(m.text, m.cues));
  const v = $("d-verdict"); v.replaceChildren(); v.className = "card " + (m.is_scam ? "warnbox" : "safebox");
  v.append(el("h2", null, m.is_scam ? "Likely scam" : "No warning"));
  v.append(el("p", null, m.is_scam ? "This looks like a " + (m.scam_type || "scam") + " message." : "We found no strong scam signs. Stay careful with links and payment requests."));
  v.append(el("p", "small", "Confidence: " + m.confidence + " · engine: " + (m.engine === "model" ? "trained model" : "demo rules")));
  const c = $("d-cues"); c.replaceChildren(); c.hidden = !m.cues.length;
  if (m.cues.length) {
    c.append(el("h2", null, "Why we flagged it"));
    const ol = el("ol", "cues"); m.cues.forEach((q) => { const li = el("li"); li.append(el("b", null, q.title), el("span", "small muted", " " + q.why)); ol.append(li); });
    c.append(ol);
  }
  $("d-saved").hidden = true;
  ["btn-report", "btn-safe", "btn-delete"].forEach((b) => { $(b).hidden = !m.id; });
}
async function openDetail(id) {
  show("detail");
  try { renderDetail(await api("/api/messages/" + encodeURIComponent(id))); } catch (err) { go("inbox"); }
}
async function sendFeedback(verdict) {
  if (!state.current || !state.current.id) return;
  await api("/api/messages/" + state.current.id + "/feedback", { method: "POST", body: { verdict } });
  $("d-saved").hidden = false;
  $("d-saved").textContent = verdict === "scam" ? "Reported. Block the sender in your phone’s messages app, and report fraud at 1930 or on the Sanchar Saathi portal (Chakshu)." : "Thanks. Marked as safe.";
}
$("btn-report").addEventListener("click", () => sendFeedback("scam"));
$("btn-safe").addEventListener("click", () => sendFeedback("safe"));
$("btn-delete").addEventListener("click", async () => {
  if (!state.current || !state.current.id) return;
  await api("/api/messages/" + state.current.id, { method: "DELETE" }); go("inbox");
});

// ---------- model ----------
async function openModel() {
  show("model");
  const { engine, paper } = await api("/api/model");
  $("m-sub").textContent = "Paper results: tested on " + paper.test_messages.toLocaleString() + " real messages";
  $("m-recall").textContent = paper.recall.value + "%"; $("m-recall-ci").textContent = "95% CI " + paper.recall.ci.join("–");
  $("m-far").textContent = paper.false_alarm_rate.value + "%"; $("m-far-ci").textContent = "95% CI " + paper.false_alarm_rate.ci.join("–");
  const langs = $("m-langs"); langs.replaceChildren();
  Object.entries(paper.macro_f1_by_language).forEach(([k, v]) => {
    const row = el("div", "bar"); const lab = el("div", "row"); lab.append(el("span", null, k), el("b", null, v + "%"));
    const track = el("div", "track"); const fill = el("div", v < 92 ? "fill low" : "fill"); fill.style.width = v + "%";
    track.append(fill); row.append(lab, track); langs.append(row);
  });
  const p = paper.per_1000_with_100_scams; const g = $("m-1000"); g.replaceChildren();
  [["caught", "scams caught"], ["missed", "scams missed"], ["false_alarms", "false alarms"]].forEach(([k, lab]) => {
    const d = el("div", "stat center"); d.append(el("b", "mid", String(p[k])), el("span", "small muted", lab)); g.append(d);
  });
  $("m-syn").textContent = "The same model trained only on AI-written messages caught " + paper.synthetic_only_same_model.caught +
    " of those 100 scams and raised " + paper.synthetic_only_same_model.false_alarms + " false alarms.";
  $("m-engine").textContent = engine === "model" ? "This app is running the trained model." :
    "This app is running demo rules, not the trained model, so these numbers do not apply to it. Set SATARK_MODEL_DIR to load the model.";
}

// ---------- settings ----------
async function openSettings() {
  show("settings"); state.me = await api("/api/me");
  document.querySelectorAll("input[name=level]").forEach((r) => { r.checked = r.value === state.me.level; });
  $("in-store").checked = state.me.store_history; $("settings-msg").textContent = "";
}
$("form-settings").addEventListener("submit", async (e) => {
  e.preventDefault();
  const level = (document.querySelector("input[name=level]:checked") || {}).value || "balanced";
  try { await api("/api/settings", { method: "PUT", body: { level, store_history: $("in-store").checked } }); $("settings-msg").textContent = "Saved."; }
  catch (err) { $("settings-msg").textContent = err.message; }
});
$("btn-logout").addEventListener("click", async () => { await api("/api/auth/logout", { method: "POST" }); state.me = null; go("auth"); });
$("form-delete").addEventListener("submit", async (e) => {
  e.preventDefault(); $("del-error").textContent = "";
  try { await api("/api/account/delete", { method: "POST", body: { password: $("in-del-pw").value } }); state.me = null; go("auth"); }
  catch (err) { $("del-error").textContent = err.message; }
});

window.addEventListener("hashchange", route);
setMode("login");
route();
