import secrets

UI_PATHS = ("/", "/ui")

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>cold-serve</title>
<style nonce="{nonce}">
:root {
  --paper: #f7f4ee; --card: #fbf9f5; --ink: #1e1c1a; --muted: #6b645b; --line: #d9d2c5;
  --clay: #b3543a; --forest: #2f6b4f;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--paper); color: var(--ink);
  font: 15px/1.5 Georgia, "Iowan Old Style", "Times New Roman", serif; }
main { max-width: 1100px; margin: 0 auto; padding: 28px 16px 48px; }
h1 { font-size: 22px; font-weight: 600; margin: 0 0 4px; }
p.lede { color: var(--muted); margin: 0 0 20px; }
.bar { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 12px; }
label { color: var(--muted); font-size: 13px; }
select, textarea, button { font: inherit; color: var(--ink); }
select { background: var(--card); border: 1px solid var(--line); border-radius: 6px; padding: 6px 8px; }
textarea { width: 100%; min-height: 180px; background: var(--card); border: 1px solid var(--line);
  border-radius: 8px; padding: 12px; resize: vertical; }
button { background: var(--card); border: 1px solid var(--line); border-radius: 6px; padding: 6px 14px;
  cursor: pointer; }
button.run { background: var(--clay); border-color: var(--clay); color: var(--card); padding: 8px 22px; }
button:disabled { opacity: .55; cursor: default; }
button:focus-visible, select:focus-visible, textarea:focus-visible { outline: 2px solid var(--forest);
  outline-offset: 2px; }
.status { color: var(--muted); font-size: 13px; min-height: 20px; }
.status.err { color: var(--clay); }
.cols { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-top: 18px; }
@media (max-width: 720px) { .cols { grid-template-columns: 1fr; } }
.pane { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; }
.pane h2 { font-size: 14px; font-weight: 600; margin: 0 0 8px; display: flex; justify-content: space-between;
  align-items: center; }
.pane pre { white-space: pre-wrap; word-wrap: break-word; margin: 0; min-height: 60px; font: inherit; }
table { width: 100%; border-collapse: collapse; margin-top: 14px; font-size: 14px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); }
th { color: var(--muted); font-weight: 400; }
td.good { color: var(--forest); }
td.bad { color: var(--clay); }
</style>
</head>
<body>
<main>
<h1>cold-serve</h1>
<p class="lede">Paste text, pick a cartridge, press Run. Everything stays on this computer.</p>
<div class="bar">
  <label for="model">Cartridge</label>
  <select id="model"></select>
  <button id="run" class="run" type="button">Run</button>
  <span id="status" class="status" role="status"></span>
</div>
<textarea id="input" aria-label="Your text" placeholder="Paste your text here"></textarea>
<div class="cols">
  <section class="pane"><h2>Before <button id="copy-before" type="button">Copy</button></h2>
    <pre id="before"></pre></section>
  <section class="pane"><h2>After <button id="copy-after" type="button">Copy</button></h2>
    <pre id="after"></pre></section>
</div>
<table aria-label="Scores">
  <thead><tr><th>Check</th><th>Before</th><th>After</th></tr></thead>
  <tbody id="scores"></tbody>
</table>
</main>
<script nonce="{nonce}">
"use strict";
const SLOP = ["delve", "tapestry", "testament to", "it's important to note", "it is important to note",
  "in today's fast-paced", "ever-evolving", "game-changer", "game changer", "unlock the", "unleash",
  "elevate", "seamless", "leverage", "robust", "cutting-edge", "navigate the", "landscape of",
  "in conclusion", "embark", "realm", "harness the", "dive into", "deep dive", "furthermore", "moreover",
  "plays a crucial role", "a myriad of", "at the end of the day", "not only", "whether you're"];
const $ = (id) => document.getElementById(id);
const words = (t) => (t.trim().match(/\\S+/g) || []).length;
const dashes = (t) => (t.match(/\\u2014/g) || []).length;
const slop = (t) => { const l = t.toLowerCase(); return SLOP.reduce((n, p) => n + l.split(p).length - 1, 0); };

function row(name, before, after, lowerIsBetter) {
  const tr = document.createElement("tr");
  const cells = [name, before, after].map((v) => {
    const td = document.createElement("td");
    td.textContent = v === null || v === undefined ? "-" : String(v);
    return td;
  });
  if (lowerIsBetter && typeof before === "number" && typeof after === "number" && before !== after) {
    cells[2].className = after < before ? "good" : "bad";
  }
  cells.forEach((td) => tr.appendChild(td));
  return tr;
}

function score(before, after, usage, ms) {
  const u = usage || {};
  const thinking = (u.completion_tokens_details || {}).reasoning_tokens;
  $("scores").replaceChildren(
    row("AI slop phrases", slop(before), after === null ? null : slop(after), true),
    row("Em-dashes", dashes(before), after === null ? null : dashes(after), true),
    row("Words", words(before), after === null ? null : words(after), false),
    row("Thinking / total tokens", null, after === null ? null :
      (thinking === undefined ? "-" : thinking) + " / " + (u.total_tokens === undefined ? "-" : u.total_tokens), false),
    row("Latency (ms)", null, ms, false));
}

function status(text, err) { $("status").textContent = text; $("status").className = err ? "status err" : "status"; }

async function loadModels() {
  try {
    const r = await fetch("/v1/models");
    const data = (await r.json()).data || [];
    const sel = $("model");
    sel.replaceChildren();
    data.forEach((m) => { const o = document.createElement("option"); o.value = m.id; o.textContent = m.id;
      sel.appendChild(o); });
    const base = document.createElement("option");
    base.value = "base"; base.textContent = "base (no cartridge)";
    sel.appendChild(base);
    const want = new URLSearchParams(location.search).get("model");
    if (data.some((m) => m.id === want)) sel.value = want;
    status(data.length + " cartridge" + (data.length === 1 ? "" : "s") + " loaded");
  } catch (e) { status("Could not load cartridges: " + e.message, true); }
}

const STAGES = { extracting_facts: "Step 1/2: Pulling out facts...", rewriting: "Step 2/2: Writing in voice...",
  scoring: "Checking score...", reranking: "Polishing a second take...", fact_lock: "Checking exact figures..." };

async function readStream(r, onEvent) {
  const reader = r.body.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  for (;;) {
    const { done, value } = await reader.read();
    buf += decoder.decode(value || new Uint8Array(), { stream: !done });
    const lines = buf.split("\\n");
    buf = done ? "" : lines.pop();
    for (const line of lines) {
      const payload = line.startsWith("data:") ? line.slice(5).trim() : "";
      if (payload && payload !== "[DONE]") onEvent(JSON.parse(payload));
    }
    if (done) return;
  }
}

let inFlight = false;

async function run() {
  if (inFlight) return;
  const text = $("input").value;
  if (!text.trim()) { status("Paste some text first.", true); return; }
  inFlight = true;
  $("run").disabled = true;
  $("before").textContent = text;
  $("after").textContent = "";
  score(text, null, null, null);
  status("Running " + $("model").value + "...");
  const t0 = performance.now();
  try {
    const r = await fetch("/v1/chat/completions", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model: $("model").value, cache_prompt: false, stream: true,
        stream_options: { include_usage: true }, messages: [{ role: "user", content: text }] }) });
    let out = "", usage, p;
    if (r.ok && (r.headers.get("content-type") || "").includes("text/event-stream")) {
      await readStream(r, (ev) => {
        if (ev.error) throw new Error(ev.error.message || "stream failed");
        if (ev.coldstack_stage) status(STAGES[ev.coldstack_stage] || ev.coldstack_stage);
        const delta = ((ev.choices || [])[0] || {}).delta || {};
        if (typeof delta.content === "string") { out += delta.content; $("after").textContent = out; }
        usage = ev.usage || usage;
        p = ev.coldstack_pipeline || p;
      });
    } else {
      const data = await r.json();
      if (!r.ok) throw new Error((data.error && data.error.message) || ("HTTP " + r.status));
      const msg = ((data.choices || [])[0] || {}).message || {};
      out = typeof msg.content === "string" ? msg.content : "";
      $("after").textContent = out;
      usage = data.usage;
      p = data.coldstack_pipeline;
    }
    const ms = Math.round(performance.now() - t0);
    score(text, out, usage, ms);
    if (!out.trim()) { status("The model returned no text. Try again or shorten the input.", true); return; }
    status((p ? "2-pass beat rewrite \u00b7 facts " + p.facts_kept + "/" + p.facts_total + " \u00b7 " +
      (typeof p.ai_score === "number" ? "AI score " + Math.round(p.ai_score * 100) + "% \u00b7 " : "") +
      (p.reranked ? "second take kept \u00b7 " : "") : "") + "Done in " + ms + " ms");
  } catch (e) { status("Run failed: " + e.message, true); }
  finally { inFlight = false; $("run").disabled = false; }
}

function copy(id) {
  const clip = typeof navigator === "undefined" ? null : navigator.clipboard;
  if (!clip || typeof clip.writeText !== "function") { status("Copy is not available in this browser", true); return; }
  try {
    clip.writeText($(id).textContent).then(() => status("Copied"), () => status("Copy failed", true));
  } catch (e) { status("Copy failed", true); }
}

$("run").addEventListener("click", run);
$("copy-before").addEventListener("click", () => copy("before"));
$("copy-after").addEventListener("click", () => copy("after"));
$("input").addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) run(); });
loadModels();
</script>
</body>
</html>
"""


def render():
    nonce = secrets.token_urlsafe(18)
    body = PAGE.replace("{nonce}", nonce).encode("utf-8")
    headers = {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": (f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                                    "connect-src 'self'; base-uri 'none'; form-action 'none'; "
                                    "frame-ancestors 'none'"),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }
    return body, headers
