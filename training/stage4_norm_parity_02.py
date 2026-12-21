import hashlib
import html
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "stage4_norm_parity_02.json"
KIT, DEMO = (Path(p).resolve() for p in sys.argv[1:])
if OUT.exists():
    raise SystemExit(f"Stopped: {OUT.name} already exists.")

fixtures = {
    "name_bad": [
        "void CWE121_example_bad(void) {",
        "int dataBadBuffer[8];", "dataBadBuffer[2] = 1;", "}",
    ],
    "name_neutral": [
        "void example(void) {",
        "int values[8];", "values[2] = 1;", "}",
    ],
    "api_and_custom_calls": [
        "memcpy(dst, src, 8);", "helper(dst); helper(src);",
    ],
    "operators_and_numbers": [
        "if (p != NULL && i < 80) p[i++] = 250;",
    ],
    "string_and_comment": [
        'logmsg("a//b"); // trailingComment', "return 1;",
    ],
    "wide_string": [r'wprintf(L"%ls\n", name);'],
    "character_and_block_comment": [
        "char c = '/'; /* marker */", "return c;",
    ],
    "empty_after_cleanup": ["// only a comment", "; { }"],
}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def tokens(value, nlines):
    # Accept explicit tokens, a flat token list, or one token list per input line.
    # Never split display text or choose a field because it matches the other side.
    if isinstance(value, dict) and "tokens" in value:
        value = value["tokens"]
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"unrecognized result: {repr(value)[:350]}")
    if value and all(isinstance(x, (list, tuple)) for x in value):
        if len(value) != nlines:
            raise ValueError(f"ambiguous nested result: {repr(value)[:350]}")
        value = [t for line in value for t in line]
    if not all(isinstance(t, str) and t and not re.search(r"\s", t) for t in value):
        raise ValueError(f"expected individual token strings: {repr(value)[:350]}")
    return list(value)

def browser_path():
    for env in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        if os.environ.get(env):
            for rel in ("Microsoft/Edge/Application/msedge.exe",
                        "Google/Chrome/Application/chrome.exe"):
                path = Path(os.environ[env]) / rel
                if path.is_file():
                    return path
    raise SystemExit("Could not locate Edge or Chrome in its usual Windows installation folder.")

def python_results(work):
    with ZipFile(KIT) as z:
        names = [n for n in z.namelist()
                 if n.rsplit("/", 1)[-1] == "norm.py" and "__MACOSX/" not in n]
        if len(names) != 1:
            raise ValueError(f"Expected one norm.py, found: {names}")
        z.extractall(work)
        source_hash = sha(z.read(names[0]))

    module_path = work / names[0]
    api_bytes = (ROOT / "stage4_normalization" / "api_list.json").read_bytes()
    api_hash = sha(api_bytes)
    if api_hash != "4a09357e0653227aa9bfc2614570f5a4ee0f16e5114ee7ab11fb0f5a94501521":
        raise SystemExit(f"STOP: api_list.json SHA-256 differs: {api_hash}")
    (module_path.parent / "api_list.json").write_bytes(api_bytes)
    print("Verified Python API-list SHA-256:", api_hash, flush=True)

    # Choose a valid C identifier covered by a wildcard, but absent as a literal entry.
    entries = json.loads(api_bytes)
    for pattern in entries:
        if "*" in pattern:
            probe_name = pattern.replace("*", "Stage4Probe")
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", probe_name) and probe_name not in entries:
                fixtures["wildcard_api"] = [f"{probe_name}(value);"]
                print(f"Wildcard fixture: {pattern} -> {probe_name}", flush=True)
                break
    else:
        raise SystemExit("STOP: no usable wildcard fixture found.")
    old_cwd = Path.cwd()
    os.chdir(module_path.parent)
    sys.path.insert(0, str(module_path.parent))
    try:
        spec = importlib.util.spec_from_file_location("stage4_reference_norm", module_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        result = {}
        for name, lines in fixtures.items():
            try:
                result[name] = tokens(module.normalize(list(lines)), len(lines))
            except Exception as exc:
                raise RuntimeError(f"Python fixture {name}: {exc}") from exc
        return source_hash, result
    finally:
        sys.path.pop(0)
        os.chdir(old_cwd)

def javascript_results(work, demo_bytes, browser):
    # Same lines, in the same order. Use the demo's own functions and API tables.
    payload = json.dumps(fixtures, ensure_ascii=True).replace("<", r"\u003c")
    probe = r"""
<script>
window.addEventListener("DOMContentLoaded", () => {
  const out = {};
  try {
    if (typeof normalizeLines !== "function")
      throw new Error("normalizeLines is not visible to the probe in this demo.");
    for (const [name, lines] of Object.entries(FIXTURES)) {
      try {
        const value = normalizeLines([...lines]);
        if (value === undefined) throw new Error("normalizeLines returned undefined");
        out[name] = {value};
      } catch (e) { out[name] = {error: String(e)}; }
    }
  } catch (e) { out.setupError = String(e); }
  const node = document.createElement("pre");
  node.id = "stage4-token-result";
  node.textContent = JSON.stringify(out);
  document.body.appendChild(node);
});
</script>
""".replace("FIXTURES", payload)
    text = demo_bytes.decode("utf-8-sig")
    pos = text.lower().rfind("</body>")
    if pos < 0:
        raise ValueError("Demo has no closing body tag; no probe was inserted.")
    page = work / "parity-demo.html"
    page.write_text(text[:pos] + probe + text[pos:], encoding="utf-8")

    proc = subprocess.run([
        str(browser), "--headless", "--disable-gpu", "--no-first-run",
        "--no-default-browser-check", "--disable-background-networking",
        f"--user-data-dir={work / 'browser-profile'}",
        "--dump-dom", page.as_uri(),
    ], capture_output=True, timeout=90)
    dom = proc.stdout.decode("utf-8", errors="replace")
    match = re.search(r'<pre id="stage4-token-result">(.*?)</pre>', dom, re.S)
    if not match:
        detail = proc.stderr.decode(errors="replace")[-500:]
        raise RuntimeError(f"Browser returned no fixture result (exit {proc.returncode}). {detail}")
    result = json.loads(html.unescape(match[1]))
    if "setupError" in result:
        raise RuntimeError(result["setupError"])
    return result

browser = browser_path()
demo_bytes = DEMO.read_bytes()
with tempfile.TemporaryDirectory(prefix="sevc-parity-") as temp:
    work = Path(temp)
    norm_hash, py = python_results(work / "kit")
    print("Actual norm.py SHA-256:", norm_hash, flush=True)
    print("Actual demo SHA-256:", sha(demo_bytes), flush=True)
    js_raw = javascript_results(work, demo_bytes, browser)

details = {}
for name, lines in fixtures.items():
    item = js_raw[name]
    try:
        if "error" in item:
            raise ValueError(item["error"])
        js = tokens(item["value"], len(lines))
        status = "MATCH" if py[name] == js else "DIFFERENT"
        details[name] = {"status": status, "python": py[name], "javascript": js}
    except ValueError as exc:
        status = "ADAPTER_ERROR"
        details[name] = {"status": status, "python": py[name], "error": str(exc)}
    print(f"{name}: {status}")
    if status != "MATCH":
        print(" ", json.dumps(details[name], ensure_ascii=True))

# Agreement alone is insufficient: two broken implementations could agree.
checks = {
    "renaming_label_bearing_identifiers_changes_nothing":
        py["name_bad"] == py["name_neutral"] and bool(py["name_bad"]),
    "numbers_80_and_250_preserved":
        {"80", "250"}.issubset(py["operators_and_numbers"]),
    "recognized_memcpy_preserved": "memcpy" in py["api_and_custom_calls"],
    "comment_and_punctuation_only_is_empty": py["empty_after_cleanup"] == [],
}
wild_name = fixtures["wildcard_api"][0].split("(", 1)[0]
checks["wildcard_call_name_preserved"] = wild_name in py["wildcard_api"]
for name, ok in checks.items():
    print(f"Policy check {name}: {'PASS' if ok else 'REVIEW'}")

passed = all(x["status"] == "MATCH" for x in details.values()) and all(checks.values())
report = {
    "status": "PASS_ON_FIXTURES" if passed else "REVIEW",
    "norm_py_sha256": norm_hash, "demo_sha256": sha(demo_bytes),
    "api_list_sha256": "4a09357e0653227aa9bfc2614570f5a4ee0f16e5114ee7ab11fb0f5a94501521",
    "browser": browser.name, "fixtures": fixtures, "results": details,
    "python_policy_checks": checks,
}
with OUT.open("x", encoding="utf-8") as f:
    json.dump(report, f, indent=2, ensure_ascii=True)
print("RESULT:", report["status"])
print("Saved:", OUT.name)

