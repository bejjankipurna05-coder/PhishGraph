/* PhishGraph front-end. Plain JavaScript, no external libraries, so it works offline. */
const $ = (s, r = document) => r.querySelector(s);
const esc = (t) => String(t ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function api(path, body) {
  const opt = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) };
  const res = await fetch(path, opt);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Request failed (" + res.status + ")");
  return data;
}
const badge = (v) => `<span class="badge ${esc(v)}">${esc(v)}</span>`;
const pct = (x) => (x === null || x === undefined ? "-" : (x * 100).toFixed(1) + "%");
function table(rows, cols) {
  if (!rows.length) return '<p class="muted">Nothing here yet.</p>';
  return '<div class="scroll"><table><thead><tr>' + cols.map((c) => `<th>${esc(c[1])}</th>`).join("") + "</tr></thead><tbody>" +
    rows.map((r) => "<tr>" + cols.map((c) => `<td>${c[2] ? c[2](r) : esc(r[c[0]])}</td>`).join("") + "</tr>").join("") + "</tbody></table></div>";
}
const meter = (score) => `<div class="meter"><div style="width:${Math.round(score * 100)}%;background:${score >= .7 ? "#e03131" : score >= .4 ? "#f08c00" : "#2f9e44"}"></div></div>`;

/* ---------------- URL page ---------------- */
function initUrl() {
  const input = $("#url-input"), btn = $("#url-btn");
  async function run() {
    btn.disabled = true;
    try {
      const r = await api("/api/url/check", { url: input.value });
      $("#url-result").classList.remove("hidden");
      $("#url-verdict").innerHTML = `<span class="verdict ${r.verdict}">${r.verdict}</span> risk score <b>${r.score.toFixed(2)}</b>${meter(r.score)}`;
      $("#url-meta").innerHTML = `Domain: <b>${esc(r.registered_domain)}</b> &bull; model: ${esc(r.model)} &bull; ML ${r.ml_score === null ? "n/a" : r.ml_score.toFixed(2)} / rules ${r.rule_score.toFixed(2)} &bull; ${r.prediction_ms} ms<br>${esc(r.note)}`;
      $("#url-findings").innerHTML = r.findings.length ? r.findings.map((f) => `<div class="finding ${f.severity}"><b>${f.severity.toUpperCase()}</b> - ${esc(f.reason)}</div>`).join("") : '<p class="muted">No suspicious patterns found by the rules.</p>';
      const maxw = Math.max(...r.feature_contributions.map((f) => Math.abs(f.weight)), 1e-9);
      $("#url-features").innerHTML = r.feature_contributions.length ? r.feature_contributions.map((f) =>
        `<div class="bar"><span class="lbl">${esc(f.text)} <small class="muted">(${f.value})</small></span><div class="track"><div class="fill ${f.weight < 0 ? "neg" : ""}" style="width:${Math.abs(f.weight) / maxw * 100}%"></div></div></div>`).join("") +
        '<p class="muted">Long bar = bigger influence. Light blue = pushes towards benign.</p>' : '<p class="muted">No trained model found. Run the training steps in the README.</p>';
      loadHistory();
    } catch (e) { alert(e.message); }
    btn.disabled = false;
  }
  async function loadHistory() {
    const rows = await api("/api/url/history");
    $("#url-history").innerHTML = table(rows, [["created", "Time"], ["url", "URL", (r) => esc(r.url.slice(0, 80))], ["score", "Score", (r) => r.score.toFixed(2)], ["verdict", "Result", (r) => badge(r.verdict)]]);
  }
  btn.onclick = run;
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
  document.querySelectorAll(".ex").forEach((a) => (a.onclick = (e) => { e.preventDefault(); input.value = a.textContent; run(); }));
  loadHistory();
}

/* ---------------- Domain page ---------------- */
function initDomain() {
  const input = $("#domain-input");
  async function run() {
    try {
      const r = await api("/api/domain/analyze", { domain: input.value });
      $("#domain-result").classList.remove("hidden");
      $("#domain-parts").innerHTML = `<table><tr><td>Host</td><td>${esc(r.host)}</td></tr><tr><td>Registered domain</td><td><b>${esc(r.registered_domain)}</b></td></tr>
        <tr><td>Subdomain</td><td>${esc(r.subdomain) || "-"}</td></tr><tr><td>Suffix</td><td>${esc(r.suffix) || "-"}</td></tr>
        <tr><td>Rule score</td><td>${r.rule_score.toFixed(2)} ${meter(r.rule_score)}</td></tr></table><p class="muted">${esc(r.note)}</p>`;
      $("#domain-findings").innerHTML = r.findings.length ? r.findings.map((f) => `<div class="finding ${f.severity}"><b>${f.severity.toUpperCase()}</b> - ${esc(f.reason)}</div>`).join("") : '<p class="muted">No suspicious patterns found.</p>';
    } catch (e) { alert(e.message); }
  }
  $("#domain-btn").onclick = run;
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
}

/* ---------------- Monitor page ---------------- */
function initMonitor() {
  const msg = $("#monitor-msg");
  async function refresh() {
    const st = await api("/api/monitor/status");
    $("#session-list").innerHTML = table(st.sessions, [["session", "Session"], ["n", "Events"], ["last", "Last update"]]);
    const sess = st.sessions.length ? st.sessions[0].session : null;
    const q = sess ? "?session=" + encodeURIComponent(sess) : "";
    const ev = await api("/api/monitor/events" + q);
    $("#events-table").innerHTML = table(ev.slice(0, 120), [["type", "Type"], ["image", "Process", (r) => esc((r.image || "").split("\\").pop())], ["pid", "PID"], ["dest_ip", "Remote", (r) => esc(r.dest_ip ? r.dest_ip + ":" + r.dest_port : r.domain || (r.file || r.registry_key || r.url || "").split("\\").pop())], ["source", "Source"]]);
    const su = await api("/api/monitor/suspicious" + q);
    $("#susp-table").innerHTML = table(su, [["image", "Process", (r) => esc((r.image || "").split("\\").pop())], ["type", "Event"], ["why", "Why flagged"]]);
  }
  async function act(btn, path, body) {
    btn.disabled = true; msg.textContent = "Working...";
    try { const r = await api(path, body); msg.textContent = r.message || ("Done: " + JSON.stringify(r)); await refresh(); }
    catch (e) { msg.textContent = "Error: " + e.message; }
    btn.disabled = false;
  }
  $("#btn-snapshot").onclick = (e) => act(e.target, "/api/monitor/collect", { source: "psutil", session: "live" });
  $("#btn-sysmon").onclick = (e) => act(e.target, "/api/monitor/collect", { source: "sysmon", session: "sysmon" });
  $("#btn-sample-bad").onclick = (e) => act(e.target, "/api/monitor/load-sample", { which: "suspicious" });
  $("#btn-sample-good").onclick = (e) => act(e.target, "/api/monitor/load-sample", { which: "benign" });
  $("#btn-trace").onclick = async () => {
    try {
      const trace = JSON.parse($("#trace-json").value);
      const r = await api("/api/monitor/api-trace", { session: $("#trace-session").value, traces: [trace] });
      $("#trace-msg").textContent = "Saved " + r.added + " trace(s) to session '" + r.session + "'.";
    } catch (e) { $("#trace-msg").textContent = "Error: " + e.message; }
  };
  refresh();
}

/* ---------------- Graph page ---------------- */
const TYPE_COLOR = { process: "#3b5bdb", url: "#e8590c", domain: "#d6336c", network: "#0b7285", file: "#5f3dc4", registry: "#2b8a3e", api: "#868e96" };
function initGraph() {
  const sel = $("#graph-session");
  api("/api/monitor/status").then((st) => {
    sel.innerHTML = st.sessions.map((s) => `<option>${esc(s.session)}</option>`).join("") || "<option>live</option>";
  });
  $("#legend").innerHTML = Object.entries(TYPE_COLOR).map(([k, c]) => `<span><i style="background:${c}"></i>${k}</span>`).join("");
  $("#graph-btn").onclick = async (e) => {
    e.target.disabled = true; $("#graph-msg").textContent = "Building graph and explaining...";
    try {
      const r = await api("/api/graph/analyze", { session: sel.value });
      $("#graph-msg").textContent = "";
      $("#graph-result").classList.remove("hidden");
      $("#graph-verdict").innerHTML = `<span class="verdict ${r.verdict}">${r.verdict}</span> behaviour risk <b>${r.score.toFixed(3)}</b>${meter(r.score)}`;
      $("#graph-meta").innerHTML = `${r.n_nodes} nodes, ${r.n_edges} edges &bull; model: ${esc(r.model)} &bull; explanation time ${r.explain_ms} ms<br>API-call trace present: <b>${r.has_api_trace ? "yes" : "no (events only)"}</b> &bull; ` +
        Object.entries(r.node_types).map(([k, v]) => `${k}: ${v}`).join(", ");
      $("#paths").innerHTML = r.paths.length ? r.paths.map((p) => '<div class="pathline">' + p.map((n) => `<span class="pill" style="background:${TYPE_COLOR[n.type]}">${esc(n.label)}</span>`).join(" &rarr; ") + "</div>").join("") : '<p class="muted">No suspicious chain found.</p>';
      $("#evidence").innerHTML = r.evidence.length ? r.evidence.map((x) => `<div class="finding ${x.importance > .5 ? "high" : x.importance > .1 ? "medium" : "low"}"><b>${esc(x.node)}</b> <small>(${x.type}, importance ${x.importance})</small><br>${x.why.map(esc).join("<br>") || '<span class="muted">No rule-based reason; the model used its learned pattern.</span>'}</div>`).join("") : '<p class="muted">No evidence.</p>';
      drawGraph(r.graph);
    } catch (err) { $("#graph-msg").textContent = "Error: " + err.message; }
    e.target.disabled = false;
  };
}

function drawGraph(g) {
  const svg = $("#graph-svg"), W = 900, H = 560, NS = "http://www.w3.org/2000/svg";
  svg.innerHTML = "";
  const nodes = g.nodes.map((n, i) => ({ ...n, x: W / 2 + 200 * Math.cos(i * 2.4), y: H / 2 + 200 * Math.sin(i * 2.4), vx: 0, vy: 0 }));
  const byId = Object.fromEntries(nodes.map((n) => [n.id, n]));
  const links = g.edges.map((e) => ({ s: byId[e.source], t: byId[e.target], type: e.type })).filter((l) => l.s && l.t);
  const gl = document.createElementNS(NS, "g"), gn = document.createElementNS(NS, "g");
  svg.append(gl, gn);
  svg.insertAdjacentHTML("afterbegin", '<defs><marker id="arr" viewBox="0 0 10 10" refX="18" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#adb5bd"/></marker></defs>');
  const lineEls = links.map((l) => { const el = document.createElementNS(NS, "line"); el.setAttribute("stroke", l.type === "occurred_before" ? "#ced4da" : "#adb5bd"); el.setAttribute("stroke-dasharray", l.type === "occurred_before" ? "3 3" : ""); el.setAttribute("marker-end", "url(#arr)"); el.innerHTML = `<title>${l.type}</title>`; gl.append(el); return el; });
  const nodeEls = nodes.map((n) => {
    const grp = document.createElementNS(NS, "g"), c = document.createElementNS(NS, "circle");
    const r = 7 + Math.round(n.importance * 9); c.setAttribute("r", r); c.setAttribute("fill", TYPE_COLOR[n.type]);
    if (n.importance > .3 || n.hint >= .9) { c.setAttribute("stroke", "#e03131"); c.setAttribute("stroke-width", 3); } else { c.setAttribute("stroke", "#fff"); c.setAttribute("stroke-width", 1.5); }
    const t = document.createElementNS(NS, "text"); t.textContent = n.label.length > 18 ? n.label.slice(0, 17) + "..." : n.label; t.setAttribute("font-size", 10); t.setAttribute("dy", r + 11); t.setAttribute("text-anchor", "middle"); t.setAttribute("fill", "#343a40");
    grp.append(c, t); grp.style.cursor = "pointer"; gn.append(grp);
    grp.onclick = () => { $("#node-detail").innerHTML = `<b>${esc(n.label)}</b><br>Type: ${n.type}<br>Risk hint: ${n.hint}<br>Model importance: ${n.importance}` + (n.note ? `<br>${esc(n.note)}` : "") + (n.reasons.length ? "<br>" + n.reasons.map(esc).join("<br>") : ""); };
    let drag = false;
    grp.onmousedown = (ev) => { drag = true; ev.preventDefault(); };
    window.addEventListener("mouseup", () => (drag = false));
    svg.addEventListener("mousemove", (ev) => { if (!drag) return; const b = svg.getBoundingClientRect(); n.x = (ev.clientX - b.left) * W / b.width; n.y = (ev.clientY - b.top) * H / b.height; n.vx = n.vy = 0; alpha = .3; });
    return grp;
  });
  let alpha = 1;
  function tick() {
    for (const a of nodes) for (const b of nodes) { if (a === b) continue; let dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy + 0.01, f = 11000 / d2; const d = Math.sqrt(d2); a.vx += dx / d * f; a.vy += dy / d * f; }
    for (const l of links) { const dx = l.t.x - l.s.x, dy = l.t.y - l.s.y, d = Math.sqrt(dx * dx + dy * dy) + 0.01, f = (d - 130) * 0.02; l.s.vx += dx / d * f; l.s.vy += dy / d * f; l.t.vx -= dx / d * f; l.t.vy -= dy / d * f; }
    for (const n of nodes) { n.vx += (W / 2 - n.x) * 0.002; n.vy += (H / 2 - n.y) * 0.002; n.x = Math.min(W - 30, Math.max(30, n.x + n.vx * alpha * .5)); n.y = Math.min(H - 30, Math.max(30, n.y + n.vy * alpha * .5)); n.vx *= .8; n.vy *= .8; }
    lineEls.forEach((el, i) => { const l = links[i]; el.setAttribute("x1", l.s.x); el.setAttribute("y1", l.s.y); el.setAttribute("x2", l.t.x); el.setAttribute("y2", l.t.y); });
    nodeEls.forEach((el, i) => el.setAttribute("transform", `translate(${nodes[i].x},${nodes[i].y})`));
    alpha *= 0.985; if (alpha > 0.02) requestAnimationFrame(tick); else requestAnimationFrame(() => { alpha = 0.02; });
  }
  tick();
}

/* ---------------- Alerts page ---------------- */
function initAlerts() {
  async function load() {
    const rows = await api("/api/alerts");
    $("#alerts-list").innerHTML = rows.length ? rows.map((a) => {
      const ev = a.evidence || {};
      const details = (ev.findings || []).map((f) => `<li>${esc(f.reason)}</li>`).join("") + (ev.paths || []).map((p) => `<li>Chain: ${p.map((n) => esc(n.label)).join(" &rarr; ")}</li>`).join("") + (ev.evidence || []).slice(0, 5).map((x) => `<li><b>${esc(x.node)}</b>: ${x.why.map(esc).join("; ") || "model pattern"}</li>`).join("");
      return `<div class="alert ${a.severity}"><div class="row wrap"><b>${esc(a.title)}</b> ${badge(a.severity)} <span class="muted">score ${a.score.toFixed(2)} &bull; ${esc(a.created)} &bull; status: ${esc(a.status)}</span></div>
      <div>${esc(a.summary)}</div><details><summary>Evidence</summary><ul>${details || "<li>-</li>"}</ul></details>
      <div class="actions"><button class="btn ghost" data-id="${a.id}" data-s="reviewed">Mark reviewed</button><button class="btn ghost" data-id="${a.id}" data-s="false_positive">False positive</button></div></div>`;
    }).join("") : '<p class="muted">No alerts yet.</p>';
    document.querySelectorAll("#alerts-list button").forEach((b) => (b.onclick = async () => { await api("/api/alerts/" + b.dataset.id + "/status", { status: b.dataset.s }); load(); }));
  }
  load();
}

/* ---------------- Performance page ---------------- */
function perfBlock(title, m) {
  if (!m) return `<section class="card"><h2>${title}</h2><p class="muted">No results yet. Run the training script (see README).</p></section>`;
  const names = Object.keys(m.models);
  const cols = [["accuracy", "Accuracy"], ["precision", "Precision"], ["recall", "Recall"], ["f1", "F1"], ["roc_auc", "ROC-AUC"], ["pr_auc", "PR-AUC"], ["false_positive_rate", "FPR"]];
  const src = m.data_source === "synthetic" ? '<span class="badge Malicious">SYNTHETIC DEMO DATA - not real-world accuracy</span>' : '<span class="badge Benign">REAL data run</span>';
  const rows = names.map((n) => `<tr><td><b>${esc(n)}</b></td>` + cols.map((c) => `<td>${m.models[n][c[0]] ?? "-"}</td>`).join("") + `<td>${m.models[n].predict_ms_per_url ?? m.models[n].predict_ms_per_graph ?? "-"}</td></tr>`).join("");
  const bars = names.map((n) => `<div class="bar"><span class="lbl">${esc(n)}</span><div class="track"><div class="fill" style="width:${(m.models[n].f1 || 0) * 100}%"></div></div><span>${m.models[n].f1}</span></div>`).join("");
  const cm = names.map((n) => { const c = m.models[n].confusion_matrix; return `<tr><td>${esc(n)}</td><td>${c.tn}</td><td>${c.fp}</td><td>${c.fn}</td><td>${c.tp}</td></tr>`; }).join("");
  return `<section class="card"><h2>${title}</h2><p>${src}</p><p class="muted">${esc(m.dataset_note)}<br>Split: ${esc(m.split_method)} &bull; train ${m.n_train} / val ${m.n_val} / test ${m.n_test} &bull; trained ${esc(m.trained_at)}</p>
  <div class="scroll"><table><thead><tr><th>Model</th>${cols.map((c) => `<th>${c[1]}</th>`).join("")}<th>ms / item</th></tr></thead><tbody>${rows}</tbody></table></div>
  <h3 style="margin-top:14px">F1-score on the test set</h3>${bars}
  <h3 style="margin-top:14px">Confusion matrices (test set)</h3><table><thead><tr><th>Model</th><th>TN</th><th>FP</th><th>FN</th><th>TP</th></tr></thead><tbody>${cm}</tbody></table></section>`;
}
function initPerformance() {
  api("/api/metrics").then((m) => {
    $("#perf-root").innerHTML = '<section class="card note">Numbers below are read from files written by the training scripts. They are <b>actual test-set results of this run</b>, but when the badge says SYNTHETIC they were measured on invented data, so they only show the pipeline works.</section>' +
      perfBlock("URL models (Logistic Regression, Random Forest, XGBoost)", m.url) + perfBlock("Behaviour-graph models (baselines on graph counts vs GCN / GraphSAGE / GAT)", m.graph);
  });
}

const PAGE = document.body.dataset.page;
({ url: initUrl, domain: initDomain, monitor: initMonitor, graph: initGraph, alerts: initAlerts, performance: initPerformance }[PAGE] || (() => {}))();
