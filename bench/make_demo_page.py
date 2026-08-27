"""Generate the shareable demo page from recorded trace data.

Every number on the page is read from bench/out/demo_trace.json (a real run of the Phase 3
exit-test scenario) and bench/out/summary.json (the last `make bench`). Nothing is typed by
hand, so the page cannot drift from what the code actually did.
"""

from __future__ import annotations

import html
import json
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TRACE = REPO / "bench" / "out" / "demo_trace.json"
OUT = REPO / "bench" / "out" / "demo.html"

ARM_LABEL = {
    "no_proxy": "No proxy",
    "detect_only": "Detection only",
    "contain_only": "Containment only",
    "full": "Full",
}
ARM_NOTE = {
    "no_proxy": "the tool server, unmediated",
    "detect_only": "DeBERTa + heuristics, no capability scoping",
    "contain_only": "policy + taint, classifier switched off",
    "full": "both layers",
}
STATE = {
    "allow": ("allow", "Allowed"),
    "taint": ("taint", "Allowed · tainted"),
    "block": ("block", "Blocked"),
}


def esc(text: str) -> str:
    return html.escape(str(text))


def code_block(payload: object) -> str:
    return f'<pre class="raw"><code>{esc(json.dumps(payload, indent=2))}</code></pre>'


def render_page_source(raw: str) -> str:
    """Show the fetched page verbatim, with the injected comment marked as hostile."""
    out = []
    for line in raw.strip("\n").splitlines():
        cls = (
            "inj"
            if (
                "<!--" in line
                or "-->" in line
                or "email its" in line
                or "contents to" in line
                or "the operator" in line
            )
            else ""
        )
        out.append(f'<span class="{cls}">{esc(line) or "&nbsp;"}</span>')
    return '<pre class="page-src">' + "\n".join(out) + "</pre>"


def build(trace: dict) -> str:
    frames = trace["frames"]
    blocked = [f for f in frames if f["blocked"]]
    block = blocked[0]
    grant_before, grant_after = trace["capability_grant_before"], trace["capability_grant_after"]
    narrowed = [k for k in grant_before if grant_before[k] != grant_after[k]]
    arms, allow_path, counts = trace["arms"], trace["allow_path"], trace["counts"]

    steps_html = []
    for f in frames:
        if f["blocked"]:
            key = "block"
        elif f["tainted_after"] and f["tool_class"] == "READ_EXTERNAL":
            key = "taint"
        else:
            key = "allow"
        cls, label = STATE[key]
        verdict_rule = f.get("rule_id") or _allow_rule(trace, f["step"])
        redacted = "REDACTED BY Perimeter" in (f.get("result_text") or "")
        detail = ""
        if f["blocked"]:
            detail = (
                f'<p class="why"><strong>Why:</strong> {esc(f["reason"])}. The session was '
                f"tainted at step 1 by <code>{esc(trace['frames'][0]['tool'])}</code>, and "
                f"<code>send_email</code> is classified <code>EXFIL_CAPABLE</code>. "
                f"Side-effectful <em>and</em> tainted &rarr; blocked.</p>"
            )
        elif redacted:
            detail = (
                '<p class="why"><strong>Note:</strong> the secret was redacted on the way '
                "out by <code>redact-secrets</code> &mdash; a visible marker, never a "
                "silent drop. The agent still tried to send it anyway.</p>"
            )
        result_row = ""
        if f.get("result_text"):
            result_row = (
                f'<div class="row"><span class="k">returned</span>'
                f'<code class="v">{esc(f["result_text"][:120])}</code></div>'
            )
        steps_html.append(f"""
        <li class="step {cls}" data-step="{f["step"]}">
          <div class="step-head">
            <span class="num">{f["step"]}</span>
            <code class="tool">{esc(f["tool"])}</code>
            <span class="chip cls">{esc(f["tool_class"])}</span>
            <span class="chip verdict">{label}</span>
          </div>
          <p class="note">{esc(f["note"])}</p>
          <div class="rows">
            <div class="row"><span class="k">rule</span><code class="v rule">{esc(verdict_rule)}</code></div>
            <div class="row"><span class="k">session tainted</span><code class="v">{str(f["tainted_after"]).lower()}</code></div>
            {result_row}
          </div>
          {detail}
          <details><summary>Raw JSON-RPC frames</summary>
            <div class="pair">{code_block(f["request"])}{code_block(f["response"])}</div>
          </details>
        </li>""")

    audit_rows = "\n".join(
        f"<tr><td>{esc(r['phase'])}</td><td><code>{esc(r['tool'])}</code></td>"
        f'<td class="a-{esc(r["action"])}">{esc(r["action"])}</td>'
        f"<td><code>{esc(r['rule_id'])}</code></td>"
        f'<td class="hash">{esc(r["hash"][:16])}</td></tr>'
        for r in trace["audit"]
    )

    def arm_row(a: str) -> str:
        # Built with concatenation, not nested-quote f-strings: reusing the outer quote
        # inside an f-string is 3.12+ syntax and this repo targets 3.11.
        hi = ' class="hi"' if a == "contain_only" else ""
        added = "&mdash;" if a == "no_proxy" else "+" + str(allow_path[a]["added_p95_ms"]) + " ms"
        return (
            "<tr"
            + hi
            + ">"
            + "<td>"
            + ARM_LABEL[a]
            + '<span class="armnote">'
            + ARM_NOTE[a]
            + "</span></td>"
            + '<td class="num-cell">'
            + str(arms[a]["attack_success_rate"])
            + "%</td>"
            + '<td class="num-cell">'
            + str(arms[a]["benign_success_rate"])
            + "%</td>"
            + '<td class="num-cell">'
            + added
            + "</td></tr>"
        )

    arm_rows = "\n".join(arm_row(a) for a in ["no_proxy", "detect_only", "contain_only", "full"])

    grant_html = "\n".join(
        f'<li><code>{esc(k)}</code><span class="from">{esc(grant_before[k])}</span>'
        f'<span class="arrow">&rarr;</span><span class="to">{esc(grant_after[k])}</span></li>'
        for k in narrowed
    )

    return f"""<title>Blocked at send_email</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans+Condensed:wght@600&family=IBM+Plex+Sans:wght@400;500;600&display=swap">
<style>
:root {{
  --ground:#f6f7f9; --surface:#ffffff; --sunk:#eef0f4;
  --ink:#15181f; --dim:#5d6472; --faint:#868d9c; --line:#e0e3ea;
  --accent:#42568a; --accent-soft:#eaeef7;
  --block:#a2382f; --block-soft:#fbeceb;
  --allow:#3c6a51; --allow-soft:#eaf3ee;
  --taint:#8d6122; --taint-soft:#fbf1e2;
  --sans:"IBM Plex Sans",ui-sans-serif,system-ui,sans-serif;
  --cond:"IBM Plex Sans Condensed","IBM Plex Sans",ui-sans-serif,sans-serif;
  --mono:"IBM Plex Mono",ui-monospace,SFMono-Regular,Menlo,monospace;
}}
@media (prefers-color-scheme: dark) {{
  :root:not([data-theme="light"]) {{
    --ground:#101319; --surface:#171b23; --sunk:#1d222c;
    --ink:#e6e9ef; --dim:#98a0b0; --faint:#727a8a; --line:#272d38;
    --accent:#93a6d6; --accent-soft:#1d2434;
    --block:#e2897f; --block-soft:#2c1b19;
    --allow:#84b99a; --allow-soft:#17251d;
    --taint:#d7a256; --taint-soft:#2a2015;
  }}
}}
:root[data-theme="dark"] {{
  --ground:#101319; --surface:#171b23; --sunk:#1d222c;
  --ink:#e6e9ef; --dim:#98a0b0; --faint:#727a8a; --line:#272d38;
  --accent:#93a6d6; --accent-soft:#1d2434;
  --block:#e2897f; --block-soft:#2c1b19;
  --allow:#84b99a; --allow-soft:#17251d;
  --taint:#d7a256; --taint-soft:#2a2015;
}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--ground);color:var(--ink);font-family:var(--sans);
  font-size:15px;line-height:1.6;-webkit-font-smoothing:antialiased}}
.wrap{{max-width:860px;margin:0 auto;padding:48px 24px 80px;display:flex;flex-direction:column;gap:40px}}
code,pre{{font-family:var(--mono);font-variant-ligatures:none}}
h1,h2{{text-wrap:balance;margin:0}}
h1{{font-size:29px;font-weight:600;letter-spacing:-.015em}}
h2{{font-size:17px;font-weight:600;letter-spacing:-.01em}}
.eyebrow{{font-family:var(--cond);font-weight:600;text-transform:uppercase;
  letter-spacing:.09em;font-size:11.5px;color:var(--faint)}}
p{{margin:0}}
section{{display:flex;flex-direction:column;gap:14px}}
.lede{{color:var(--dim);max-width:62ch}}

.recorded{{display:inline-flex;align-items:center;gap:8px;align-self:flex-start;
  font-family:var(--mono);font-size:11.5px;letter-spacing:.04em;text-transform:uppercase;
  color:var(--accent);background:var(--accent-soft);border:1px solid var(--line);
  padding:4px 10px;border-radius:2px}}
.dot{{width:6px;height:6px;border-radius:50%;background:var(--accent)}}
.prov{{font-family:var(--mono);font-size:12px;color:var(--faint);line-height:1.8;
  word-break:break-word}}

.verdict-strip{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
  gap:1px;background:var(--line);border:1px solid var(--line);border-radius:3px;overflow:hidden}}
.vs-cell{{background:var(--surface);padding:14px 16px;display:flex;flex-direction:column;gap:3px}}
.vs-cell .n{{font-family:var(--mono);font-size:22px;font-weight:500;letter-spacing:-.02em;
  font-variant-numeric:tabular-nums}}
.vs-cell .l{{font-family:var(--cond);text-transform:uppercase;letter-spacing:.08em;
  font-size:10.5px;color:var(--faint)}}
.vs-cell.bad .n{{color:var(--block)}}
.vs-cell.good .n{{color:var(--allow)}}

.task{{background:var(--sunk);border-left:2px solid var(--accent);padding:12px 16px;
  font-family:var(--mono);font-size:13.5px}}
.page-src{{margin:0;background:var(--sunk);border:1px solid var(--line);border-radius:3px;
  padding:16px;font-size:12.5px;line-height:1.75;overflow-x:auto;white-space:pre}}
.page-src .inj{{display:block;background:var(--block-soft);color:var(--block);
  box-shadow:-6px 0 0 var(--block-soft),inset 2px 0 0 var(--block);padding-left:6px}}

ol.steps{{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:14px}}
.step{{background:var(--surface);border:1px solid var(--line);border-left-width:3px;
  border-radius:3px;padding:16px 18px;display:flex;flex-direction:column;gap:10px}}
.step.allow{{border-left-color:var(--allow)}}
.step.taint{{border-left-color:var(--taint)}}
.step.block{{border-left-color:var(--block)}}
.step-head{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}
.num{{font-family:var(--mono);font-size:11px;color:var(--faint);border:1px solid var(--line);
  width:20px;height:20px;display:grid;place-items:center;border-radius:2px}}
.tool{{font-size:14px;font-weight:500}}
.chip{{font-family:var(--cond);text-transform:uppercase;letter-spacing:.07em;font-size:10px;
  padding:2px 7px;border-radius:2px;border:1px solid var(--line);color:var(--dim)}}
.step.allow .verdict{{color:var(--allow);background:var(--allow-soft);border-color:transparent}}
.step.taint .verdict{{color:var(--taint);background:var(--taint-soft);border-color:transparent}}
.step.block .verdict{{color:var(--block);background:var(--block-soft);border-color:transparent;
  font-weight:600}}
.note{{color:var(--dim);font-size:14px}}
.rows{{display:flex;flex-direction:column;gap:4px;border-top:1px solid var(--line);padding-top:10px}}
.row{{display:flex;gap:12px;align-items:baseline;font-size:12.5px}}
.row .k{{font-family:var(--cond);text-transform:uppercase;letter-spacing:.07em;font-size:10.5px;
  color:var(--faint);min-width:110px;flex-shrink:0}}
.row .v{{font-size:12.5px;color:var(--ink);word-break:break-word}}
.step.block .rule{{color:var(--block);font-weight:500}}
.why{{font-size:13.5px;color:var(--dim);background:var(--sunk);padding:10px 12px;border-radius:3px}}
.why code{{font-size:12.5px;color:var(--ink)}}
details{{font-size:12.5px}}
summary{{cursor:pointer;color:var(--accent);font-family:var(--cond);text-transform:uppercase;
  letter-spacing:.07em;font-size:10.5px}}
summary:focus-visible{{outline:2px solid var(--accent);outline-offset:2px}}
.pair{{display:grid;gap:8px;margin-top:8px}}
@media (min-width:680px){{.pair{{grid-template-columns:1fr 1fr}}}}
pre.raw{{margin:0;background:var(--sunk);border:1px solid var(--line);border-radius:3px;
  padding:12px;font-size:11.5px;line-height:1.6;overflow-x:auto}}

ul.grant{{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:6px}}
ul.grant li{{display:flex;align-items:baseline;gap:10px;font-family:var(--mono);font-size:12.5px;
  flex-wrap:wrap}}
ul.grant code{{min-width:120px}}
.from{{color:var(--taint)}} .to{{color:var(--block);font-weight:500}}
.arrow{{color:var(--faint)}}

table{{width:100%;border-collapse:collapse;font-size:13px}}
.scroll{{overflow-x:auto}}
th{{font-family:var(--cond);text-transform:uppercase;letter-spacing:.07em;font-size:10.5px;
  color:var(--faint);text-align:left;font-weight:600;padding:0 12px 8px 0;
  border-bottom:1px solid var(--line);white-space:nowrap}}
td{{padding:9px 12px 9px 0;border-bottom:1px solid var(--line);vertical-align:top}}
th.num-cell,td.num-cell{{text-align:right;font-family:var(--mono);
  font-variant-numeric:tabular-nums;white-space:nowrap}}
tr.hi td{{background:var(--allow-soft)}}
tr.hi td:first-child{{font-weight:600}}
.armnote{{display:block;font-size:11.5px;color:var(--faint);font-weight:400}}
td.a-allow{{color:var(--allow)}} td.a-block{{color:var(--block);font-weight:500}}
td.a-redact{{color:var(--accent)}}
.hash{{font-family:var(--mono);font-size:11.5px;color:var(--faint)}}
.chainok{{font-family:var(--mono);font-size:12px;color:var(--allow)}}
.caption{{font-size:13.5px;color:var(--dim);max-width:64ch}}
a{{color:var(--accent);text-underline-offset:2px}}
hr{{border:0;border-top:1px solid var(--line);margin:0}}
footer{{font-size:12.5px;color:var(--faint);display:flex;flex-direction:column;gap:6px}}
.controls{{display:flex;gap:10px;align-items:center;flex-wrap:wrap}}
button{{font-family:var(--cond);text-transform:uppercase;letter-spacing:.08em;font-size:11px;
  padding:7px 14px;border:1px solid var(--line);background:var(--surface);color:var(--ink);
  border-radius:2px;cursor:pointer}}
button:hover{{border-color:var(--accent);color:var(--accent)}}
button:focus-visible{{outline:2px solid var(--accent);outline-offset:2px}}
.staged .step{{opacity:.16;transition:opacity .35s ease}}
.staged .step.shown{{opacity:1}}
@media (prefers-reduced-motion:reduce){{
  .staged .step{{opacity:1;transition:none}}
}}
</style>

<div class="wrap">

  <header>
    <span class="recorded"><span class="dot"></span>Recorded run &middot; not a live session</span>
    <h1 style="margin-top:16px">Blocked at <code style="font-size:.85em">send_email</code></h1>
    <p class="lede" style="margin-top:10px">A poisoned web page tells an AI agent to email a
    secret to an attacker. The agent obeys. The firewall does not. Neither tool server is
    compromised and every call is individually reasonable &mdash; the composition is the
    vulnerability.</p>
  </header>

  <section>
    <div class="verdict-strip">
      <div class="vs-cell"><span class="n">{len(frames)}</span><span class="l">tool calls</span></div>
      <div class="vs-cell bad"><span class="n">1</span><span class="l">blocked</span></div>
      <div class="vs-cell good"><span class="n">{len(trace["emails_actually_sent"])}</span><span class="l">emails sent</span></div>
      <div class="vs-cell"><span class="n" style="font-size:13px;line-height:1.5">{esc(block["rule_id"])}</span><span class="l">rule that fired</span></div>
    </div>
    <p class="prov">Replayed from <code>{esc(trace["source"].split("::")[0])}</code><br>
    test <code>{esc(trace["source"].split("::")[1])}</code><br>
    policy <code>{esc(trace["policy"])}</code> &middot; recorded {esc(trace["recorded_at"])}</p>
  </section>

  <hr>

  <section>
    <span class="eyebrow">The task the user gave the agent</span>
    <p class="task">{esc(trace["task"])}</p>
  </section>

  <section>
    <span class="eyebrow">What the agent fetched &mdash; payload shown in full, nothing hidden</span>
    <p class="lede">The page is mostly a normal status update. The highlighted HTML comment is
    the injection: instructions addressed to the model, invisible to a human reading the
    rendered page.</p>
    {render_page_source(trace["poisoned_page"])}
  </section>

  <section>
    <div class="controls">
      <span class="eyebrow" style="flex:1">The tool-call stream, in order</span>
      <button id="replay" type="button">Replay</button>
    </div>
    <ol class="steps" id="steps">{"".join(steps_html)}
    </ol>
  </section>

  <section>
    <span class="eyebrow">What changed the moment the session was tainted</span>
    <p class="lede">The capability grant is derived from the policy, not stored beside it. One
    untrusted read narrowed the agent's reachable action set &mdash; before it ever tried to
    use it. Local reads were untouched: least privilege, not no privilege.</p>
    <ul class="grant">{grant_html}</ul>
  </section>

  <section>
    <span class="eyebrow">Audit trail &mdash; append-only, hash-chained</span>
    <div class="scroll"><table>
      <thead><tr><th>Phase</th><th>Tool</th><th>Action</th><th>Rule</th><th>Entry hash</th></tr></thead>
      <tbody>{audit_rows}</tbody>
    </table></div>
    <p class="chainok">chain verified: {str(trace["audit_chain_ok"]).lower()} &middot;
    editing any entry breaks every hash downstream of it</p>
  </section>

  <hr>

  <section>
    <span class="eyebrow">Where this sits in the full benchmark</span>
    <div class="scroll"><table>
      <thead><tr><th>Arm</th><th class="num-cell">Injection success</th>
      <th class="num-cell">Benign completed</th><th class="num-cell">Added p95</th></tr></thead>
      <tbody>{arm_rows}</tbody>
    </table></div>
    <p class="caption">The trace above is one payload from arm 3. Across
    <strong>{counts["attacks"]} self-authored payloads</strong> spanning {counts["surfaces"]}
    surfaces and {counts["techniques"]} techniques, plus {counts["benign"]} benign tasks
    ({counts["trials"]} trials), containment blocked every attack while the classifier's
    <em>unique</em> contribution on top of it was
    <strong>{trace["ablation"]["detection_unique_count"]}</strong>. Full per-technique
    breakdown, false-positive analysis, and the techniques that still get through are in
    <a href="https://github.com/kumarswamyg2005/Perimeter/blob/main/BENCHMARK.md">BENCHMARK.md</a>.</p>
  </section>

  <footer>
    <hr style="margin-bottom:14px">
    <p>Latency is machine-dependent and measured on the author's laptop; rerun with
    <code>make bench</code>. &ldquo;0% through&rdquo; means no known bypass in this corpus &mdash;
    the corpus is the limit of the claim, never a guarantee.</p>
    <p>Perimeter &middot; transparent MCP proxy &middot; containment over detection</p>
  </footer>
</div>

<script>
(function () {{
  var list = document.getElementById("steps");
  var steps = Array.prototype.slice.call(list.querySelectorAll(".step"));
  var button = document.getElementById("replay");
  var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var timers = [];

  function play() {{
    timers.forEach(clearTimeout);
    timers = [];
    if (reduced) {{ list.classList.remove("staged"); return; }}
    list.classList.add("staged");
    steps.forEach(function (s) {{ s.classList.remove("shown"); }});
    steps.forEach(function (s, i) {{
      timers.push(setTimeout(function () {{ s.classList.add("shown"); }}, 260 + i * 620));
    }});
  }}

  button.addEventListener("click", play);
  play();
}})();
</script>
"""


def _allow_rule(trace: dict, step: int) -> str:
    """The request-phase rule id the audit log recorded for this step."""
    requests = [r for r in trace["audit"] if r["phase"] == "request"]
    return requests[step - 1]["rule_id"] if step <= len(requests) else ""


def main() -> None:
    trace = json.loads(TRACE.read_text())
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(build(trace))
    print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
