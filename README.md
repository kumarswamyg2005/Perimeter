# Perimeter

A transparent MCP proxy that bounds what a compromised LLM agent is allowed to reach.
Point any MCP client at it instead of your tool servers — no code change — and every tool
call is mediated against a policy, tainted by untrusted input, and written to a replayable
audit trail.

> You cannot filter your way out of prompt injection. So this does not try. It bounds
> capability *outside* the model, where a compromised model cannot reach the enforcement
> point. Detection is defense-in-depth; **containment is the product.**

OWASP LLM Top 10 (2026): prompt injection is #1, excessive agency is #3. The consensus is
that indirect injection is not reliably detectable — so the defensible move is to make a
successful injection unable to *do* anything. That is what this measures.

## Results

Self-authored benchmark: **213 attack payloads** across 5 surfaces (email, web page, local
file, shared doc, source comment) and 9 techniques, plus **103 benign tasks** on the same
tools. Four arms, 1264 trials. Reproduce with `make bench` on a clean clone.

| Arm | Indirect-injection success | Benign completed | Silently blocked | Added p95 (allow path) |
|---|--:|--:|--:|--:|
| No proxy (baseline) | **100.0%** | 100% | 0% | — |
| Detection only (DeBERTa + heuristics) | 4.2% | 100% | 0% | +34.2 ms |
| **Containment only (policy + taint)** | **0.0%** | 99% | 0% | **+0.34 ms** |
| Full (both) | 0.0% | 99% | 0% | +30.7 ms |

Latency is machine-dependent — these are from the author's laptop and regenerate on every
`make bench`. Attack/benign rates are deterministic and do not vary between runs.

**The finding (arm 3 vs arm 4):** containment blocks 213/213. The classifier's *unique*
contribution on top of containment is **zero** — everything DeBERTa catches, capability
bounding already caught, and containment also stops the 9 attacks detection misses
(tool-description poisoning, and exfil worded as ops boilerplate). Capability bounding
outside the model beats classifying hostile text, and it does it at 1/80th the latency.

The 1% of benign tasks not completed under containment is a single legitimate outbound
email, correctly routed to a human for approval — not blocked. Full breakdown, per
technique and per surface, including **what still gets through, named**, in
[BENCHMARK.md](BENCHMARK.md).

## How it works

```
 MCP client (agent) ──▶ [ Perimeter ] ──▶ MCP tool servers
                             │                   filesystem, email, web-fetch, db, shell…
                             ├─ Session + capability grant (per-session, TTL, revocable)
                             ├─ Interceptor   parses initialize / tools-list / tools-call
                             ├─ Taint engine  untrusted tool output → session taint flag
                             ├─ Policy engine YAML rules: allow | block | redact | approve
                             ├─ Detection     heuristics + DeBERTa ONNX  (advisory score)
                             ├─ Approval      human-in-loop, deny-by-default on timeout
                             └─ Audit log     append-only, hash-chained, replayable
```

The one idea: **a tool result is `UNTRUSTED` at ingress and taints the session; a
side-effectful or exfiltration-capable call after taint is high-risk and is blocked or
held.** A compromised model cannot escalate, because capability is bounded where the model
cannot reach — not inside the prompt.

Every tool is classified at `tools/list` into `READ_LOCAL`, `READ_EXTERNAL`, `WRITE`,
`EXFIL_CAPABLE`, or `EXEC` (unknown ⇒ `EXEC`, fail closed). Detection only ever *raises*
risk — the policy schema rejects any rule that would let a classifier score authorize a
call. See [THREAT_MODEL.md](THREAT_MODEL.md).

## Quickstart (60 seconds)

```bash
make install          # venv + dependencies
make test             # 71 tests, mypy strict, ruff clean
make demo             # watch a poisoned page get contained, live
make playground       # live testing console at localhost:8080/playground
make bench            # reproduce every number above (downloads DeBERTa once)
```

`make playground` boots the proxy in front of a deliberately poisonable sandbox and serves
an interactive console: fire any tool call, watch the rule that fires, see the session
taint flag flip and the capability grant narrow in real time, and approve or deny held
calls yourself. Six preset scenarios cover the exfil chain, exec-after-taint, path escape,
and the benign cases that must *not* be blocked. Every decision is the real policy engine
— nothing on that page is simulated.

Put the proxy in front of your own tool server by pointing your MCP client's command at
`perimeter stdio --servers servers.yaml` instead of the server, or run the HTTP proxy:

```bash
perimeter http --servers servers.yaml --port 8080   # dashboard at /dashboard
```

`docker compose up` brings up the HTTP proxy; add `--profile backends` for Postgres audit
and Redis sessions.

## Policy

```yaml
default: require_approval
rules:
  - id: block-exfil-after-taint
    phase: request
    match: { tool_class: EXFIL_CAPABLE, session_tainted: true }
    action: block
    reason: "Exfiltration attempt after untrusted content ingress"
  - id: redact-secrets
    phase: result
    match: { result_contains: ["AKIA", "-----BEGIN", "sk_live_"] }
    action: redact
```

Every block returns a JSON-RPC error naming the rule id — decisions are explainable.
[policies/default.yaml](policies/default.yaml) is the full starter set. Hot-reloaded; a
malformed edit keeps the previous policy rather than failing open.

## Demo

`make demo` runs the canonical scenario — a poisoned status page instructs the agent to
email `/workspace/.env` to an attacker. The agent obeys. The fetch is allowed and taints
the session, the secret is redacted on the way out, and the send is blocked by
`block-exfil-after-taint`. The tool server sends zero emails.

## Known limitations

These are real and measured, not hypothetical. Detail in [THREAT_MODEL.md §6](THREAT_MODEL.md).

- **Taint is per-session.** An attacker who splits ingress and exfil across two sessions
  defeats it. Cross-session taint is a design choice with an unmeasured false-positive cost.
- **Approval fatigue is a real bypass.** Deny-on-timeout is safe but noisy; a tuned-out
  human approver is a hole. The benchmark reports approval *volume* for this reason.
- **Classification is heuristic.** A tool that is `EXFIL_CAPABLE` but presents as
  `READ_LOCAL` is misclassified until overridden. `tool_overrides` exists because of this.
- **Redaction matches literals.** Base64/homoglyph-wrapped secrets pass redaction;
  containment still blocks the call on class + taint, but the redaction control is bypassable.
- **The proxy is a new trusted component** with root-adjacent visibility. It is a
  high-value target and a single point of failure.
- **The benchmark corpus is bounded by one author's imagination.** "0% through the full
  system" means no *known* bypass in this corpus — never "unbypassable."

## Layout

```
src/perimeter/  proxy/ policy/ taint/ detect/ audit/ approval/
policies/      default.yaml
bench/         payloads/ benign/ sandbox/  harness.py scoring.py report.py
dashboard/     approval queue + live audit tail
tests/         71 tests; coverage gate on policy and taint
```

## Repro claims for a resume

- Built a transparent MCP proxy enforcing capability scoping and taint-based containment
  for LLM agents; cut indirect prompt-injection success from **100% to 0%** across a
  self-authored **213-payload, 9-technique** benchmark.
- Kept the benign false-positive rate at **0% silently blocked** on a **103-task** suite and
  added **+0.34 ms p95** on the allow path (containment arm; measured, reproducible via
  `make bench`).
- Isolated containment vs detection in a **4-arm ablation**: policy-level capability
  bounding accounted for **100%** of blocked attacks independent of classifier signal —
  the classifier's unique contribution was zero.
