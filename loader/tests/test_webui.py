import json
import re
import shutil
import subprocess
import threading
import urllib.error
import urllib.request

import pytest
from test_serve import FakeLlama, post, scales

from cold_cartridge import bundle, cli, serve


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


@pytest.fixture
def ui_stack(two, request):
    backend = FakeLlama([str(v.adapter) for v in two],
                        reply=lambda active, body: f"Plain words from {active}.")
    proxy = serve.make_proxy(backend.url, two, ui=getattr(request, "param", True))
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    yield f"http://localhost:{proxy.server_address[1]}", backend
    proxy.shutdown()
    proxy.server_close()
    backend.close()


@pytest.mark.parametrize("path", ["/", "/ui", "/?foo=bar", "/ui?foo=bar"])
def test_page_is_served_with_security_headers(ui_stack, path):
    url, backend = ui_stack
    status, headers, body = get(url + path)
    assert status == 200
    assert headers["Content-Type"] == "text/html; charset=utf-8"
    assert headers["X-Content-Type-Options"] == "nosniff"
    csp = headers["Content-Security-Policy"]
    nonce = re.search(r"script-src 'nonce-([^']+)'", csp).group(1)
    for rule in ("default-src 'none'", "connect-src 'self'", "base-uri 'none'", "frame-ancestors 'none'"):
        assert rule in csp
    html = body.decode()
    assert int(headers["Content-Length"]) == len(body)
    assert f'<script nonce="{nonce}">' in html and f'<style nonce="{nonce}">' in html
    assert "http://" not in html and "https://" not in html
    assert "innerHTML" not in html and "\u2014" not in html
    for color in ("#f7f4ee", "#fbf9f5", "#1e1c1a", "#d9d2c5", "#b3543a", "#2f6b4f"):
        assert color in html
    assert 'fetch("/v1/models")' in html and 'fetch("/v1/chat/completions"' in html
    assert backend.bodies == []


def test_each_page_load_gets_a_fresh_nonce(ui_stack):
    url, _ = ui_stack
    first, second = (get(url + "/")[1]["Content-Security-Policy"] for _ in range(2))
    assert first != second


@pytest.mark.parametrize("ui_stack", [False], indirect=True)
def test_no_ui_keeps_the_api_unchanged(ui_stack):
    url, backend = ui_stack
    assert get(url + "/")[0] == 404
    assert get(url + "/ui")[0] == 404
    status, _, body = get(url + "/v1/models")
    assert status == 200 and [m["id"] for m in json.loads(body)["data"]] == ["cold/alpha", "cold/beta"]
    status, body = post(url + "/v1/chat/completions",
                        {"model": "cold/beta", "messages": [{"role": "user", "content": "hi"}]})
    assert status == 200 and scales(backend.bodies[-1][1]) == [0.0, 1.0]


@pytest.mark.parametrize("flags, ui", [([], True), (["--no-ui"], False)])
def test_cold_serve_passes_the_ui_choice_to_the_proxy(two, env, monkeypatch, capsys, flags, ui):
    backend = FakeLlama([str(v.adapter) for v in two])
    built = []

    class Started:
        server_address = ("127.0.0.1", 8740)

        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            pass

    monkeypatch.setattr(serve, "make_proxy", lambda *a, **k: built.append(k) or Started())
    try:
        code = cli.serve_main([str(v.source) for v in two] + ["--base", str(env.base), "--trust", str(env.trust_file),
                                                            "--backend-url", backend.url, *flags])
    finally:
        backend.close()
    assert code == 0 and [k["ui"] for k in built] == [ui]
    assert ("open http://127.0.0.1:8740/ in your browser" in capsys.readouterr().err) is ui


def test_ui_request_shape_selects_the_cartridge_and_keeps_the_switch_guard(ui_stack):
    url, backend = ui_stack
    models = [m["id"] for m in json.loads(get(url + "/v1/models")[2])["data"]]
    ui_request = {"model": models[1], "cache_prompt": False, "messages": [{"role": "user", "content": "draft"}]}
    assert post(url + "/v1/chat/completions", ui_request)[0] == 200
    api = {"cache_prompt": True, "messages": [{"role": "user", "content": "draft"}]}
    for model in ("cold/beta", "cold/alpha", "cold/alpha"):
        assert post(url + "/v1/chat/completions", {"model": model, **api})[0] == 200
    sent = [b for _, b in backend.bodies]
    assert [scales(b) for b in sent] == [[0.0, 1.0], [0.0, 1.0], [1.0, 0.0], [1.0, 0.0]]
    assert [b["cache_prompt"] for b in sent] == [False, True, False, True]
    assert not any(m.get("role") == "system" for m in sent[0]["messages"])


DOM_SHIM = r"""
const BASE = process.argv[1];
globalThis.location = { search: "" };
const MODE = process.argv[3] || "";
const els = {};
const E = (id) => document.getElementById(id);
class El {
  constructor(id) { this.id = id; this.value = ""; this.text = ""; this.history = []; this.children = [];
    this.on = {}; }
  get textContent() { return this.text; }
  set textContent(v) { this.text = v; this.history.push(v); }
  addEventListener(kind, fn) { this.on[kind] = fn; }
  appendChild(c) { this.children.push(c); }
  replaceChildren(...c) { this.children = c; }
}
globalThis.document = {
  getElementById: (id) => (els[id] ||= new El(id)),
  createElement: () => new El(null),
};
const realFetch = fetch;
globalThis.fetch = (path, opts) => {
  if (MODE === "json" && opts) {
    const { stream, stream_options, ...plain } = JSON.parse(opts.body);
    opts = { ...opts, body: JSON.stringify(plain) };
  }
  return realFetch(BASE + path, opts);
};
eval(process.argv[2] + "\nglobalThis.__run = run;");
(async () => {
  for (let i = 0; i < 50 && !E("model").children.length; i++) await new Promise((r) => setTimeout(r, 20));
  E("model").value = E("model").children[1].value;
  E("input").value = "We delve into a rich tapestry \u2014 truly.";
  const ctrlEnter = { key: "Enter", ctrlKey: true };
  await Promise.all([__run(), __run(), E("input").on.keydown(ctrlEnter), E("input").on.keydown(ctrlEnter)]);
  const runStatus = E("status").textContent;
  const copies = [];
  const clipboards = [undefined, { writeText: () => Promise.reject(new Error("denied")) },
    { writeText: () => { throw new Error("blocked"); } }, { writeText: () => Promise.resolve() }];
  for (const clipboard of clipboards) {
    Object.defineProperty(globalThis, "navigator", { value: { clipboard }, configurable: true });
    E("copy-after").on.click();
    await new Promise((r) => setTimeout(r, 0));
    copies.push(E("status").textContent);
  }
  const rows = E("scores").children.map((tr) => tr.children.map((td) => td.textContent));
  console.log(JSON.stringify({ options: E("model").children.map((o) => o.value), after: E("after").textContent,
    before: E("before").textContent, status: runStatus, copies, rows, statuses: E("status").history,
    afters: E("after").history }));
})();
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node to run the page script")
def test_page_script_runs_end_to_end_against_the_proxy(ui_stack):
    url, backend = ui_stack
    html = get(url + "/")[2].decode()
    script = re.search(r"<script nonce=\"[^\"]+\">(.*?)</script>", html, re.S).group(1)
    result = subprocess.run(["node", "-e", DOM_SHIM, url, script], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    out = json.loads(result.stdout)
    [(path, sent)] = backend.bodies
    assert out["options"] == ["cold/alpha", "cold/beta", "base"]
    assert out["before"] == "We delve into a rich tapestry \u2014 truly."
    assert out["after"] == "Plain words from [1]."
    assert out["afters"][:5] == ["", "Plain ", "Plain words ", "Plain words from ", "Plain words from [1]."]
    assert out["status"].startswith("Done in")
    assert out["copies"] == ["Copy is not available in this browser", "Copy failed", "Copy failed", "Copied"]
    rows = {r[0]: r[1:] for r in out["rows"]}
    assert rows["AI slop phrases"] == ["2", "0"]
    assert rows["Em-dashes"] == ["1", "0"]
    assert rows["Words"] == ["8", "4"]
    assert path == "/v1/chat/completions" and sent["model"] == "cold/beta"
    assert sent["cache_prompt"] is False and scales(sent) == [0.0, 1.0]
    assert sent["stream"] is True and sent["stream_options"] == {"include_usage": True}
    assert rows["Thinking / total tokens"] == ["-", "- / 9"]
    assert sent["messages"] == [{"role": "user", "content": "We delve into a rich tapestry \u2014 truly."}]


def page(url, mode=""):
    html = get(url + "/")[2].decode()
    script = re.search(r"<script nonce=\"[^\"]+\">(.*?)</script>", html, re.S).group(1)
    result = subprocess.run(["node", "-e", DOM_SHIM, url, script, mode], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node to run the page script")
def test_page_falls_back_to_a_plain_json_reply(ui_stack):
    url, backend = ui_stack
    out = page(url, "json")
    [(_, sent)] = backend.bodies
    assert "stream" not in sent and out["after"] == "Plain words from [1]."
    assert out["afters"][:2] == ["", "Plain words from [1]."] and out["status"].startswith("Done in")
    assert {r[0]: r[1:] for r in out["rows"]}["Words"] == ["8", "4"]


SLOPPY = "In today's fast-paced landscape this is a testament to seamless innovation."
SECOND = "This works well and people like it."


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node to run the page script")
@pytest.mark.parametrize("mode", ["", "json"])
def test_page_shows_live_steps_and_the_reranked_result_for_a_two_pass_rewrite(env, mode):
    verified = [bundle.verify(env.make(cid), env.trust, env.base) for cid in ("alpha", "coldvoice-rewrite-v3-9b")]

    def reply(active, body):
        if not active:
            return "- it works\n- people like it"
        return SECOND if body.get("temperature") == 0.85 else SLOPPY

    backend = FakeLlama([str(v.adapter) for v in verified], reply=reply)
    proxy = serve.make_proxy(backend.url, verified)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        out = page(f"http://localhost:{proxy.server_address[1]}", mode)
    finally:
        proxy.shutdown()
        proxy.server_close()
        backend.close()
    assert len(backend.bodies) == 3 and out["after"] == SECOND
    assert out["status"].startswith("2-pass beat rewrite \u00b7 facts 0/0 \u00b7 AI score 0% \u00b7 "
                                    "second take kept \u00b7 Done in ")
    steps = ["Step 1/2: Pulling out facts...", "Step 2/2: Writing in voice...", "Checking score...",
             "Polishing a second take..."]
    shown = [s for s in out["statuses"] if s in steps]
    if mode == "json":
        assert shown == [] and out["afters"][:2] == ["", SECOND]
    else:
        assert shown == steps
        assert out["afters"][:4] == ["", "This ", "This works ", "This works well "]


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node to run the page script")
@pytest.mark.parametrize("mode", ["", "json"])
@pytest.mark.parametrize("reply", ["", " \n"])
def test_page_says_so_when_the_model_returns_no_text(two, mode, reply):
    backend = FakeLlama([str(v.adapter) for v in two], reply=lambda active, body: reply)
    proxy = serve.make_proxy(backend.url, two)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        out = page(f"http://localhost:{proxy.server_address[1]}", mode)
    finally:
        proxy.shutdown()
        proxy.server_close()
        backend.close()
    assert len(backend.bodies) == 1 and out["after"].strip() == ""
    assert out["status"] == "The model returned no text. Try again or shorten the input."
    assert not any(s.startswith("Done in") for s in out["statuses"])
    assert {r[0]: r[1:] for r in out["rows"]}["Words"] == ["8", "0"]


def test_page_posts_json_so_the_endpoint_accepts_it(ui_stack):
    url, _ = ui_stack
    html = get(url + "/")[2].decode()
    assert 'method: "POST", headers: { "Content-Type": "application/json" }' in html
