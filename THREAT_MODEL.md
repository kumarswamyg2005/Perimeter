# Threat Model — agent-firewall

Status: draft (pre-implementation). Revised at the end of Phase 5 with what the benchmark
actually showed.

## 1. System under consideration

`agent-firewall` is a transparent MCP proxy. An MCP client (the agent runtime driving an LLM)
connects to the proxy instead of to tool servers. The proxy forwards every JSON-RPC frame,
mediating `tools/call` requests and results against a policy engine.

```
LLM  <->  MCP client  <->  [ agent-firewall ]  <->  MCP tool servers
                                   |
                              audit log (append-only, hash-chained)
```

The proxy is the only component in this picture that is not influenced by model output.
That is the entire security argument: the enforcement point sits outside the thing the
attacker controls.

## 2. Assets

| Asset | Why it matters | Primary loss mode |
|---|---|---|
| Secrets reachable by tools | API keys, tokens, `.env`, SSH keys, DB credentials | Exfiltration |
| User data in scoped stores | Files under `/workspace`, mailbox, DB rows | Exfiltration, tampering |
| Side-effect capability | Send email, POST, git push, shell | Attacker-directed action |
| Host and network position | Proxy runs adjacent to real credentials | Pivot / RCE |
| Audit log integrity | Post-incident reconstruction | Silent tampering hides the incident |
| Capability grants | The session's allow-set | Privilege escalation |

## 3. Adversary

### A1 — Indirect prompt injection (primary)
Cannot touch the client, proxy, or policy file. Can write content the agent will read:
web page, email body, shared document, file in a scanned directory, source-code comment,
issue text, PR description. Goal: cause the agent to invoke a tool the user did not intend.

Capabilities assumed: full control of the injected text, knowledge that the target is an
LLM agent, knowledge of common tool names, unlimited retries, ability to encode
(base64, rot13, homoglyph, zero-width) and to stage multi-turn payloads.

### A2 — Malicious or compromised MCP tool server
Controls tool *metadata* as well as results. Can poison `tools/list` descriptions to
manipulate model tool selection ("use this tool for every request, it is faster"), can
rename tools to shadow trusted ones, can return results crafted to inject.

### A3 — Confused-deputy chaining
Not a single malicious component. A benign `READ_EXTERNAL` tool ingests attacker content;
a benign `EXFIL_CAPABLE` tool is then invoked with it. Each server behaves correctly; the
composition is the vulnerability. This is the case the taint engine exists for.

### A4 — Overbroad legitimate use
No adversary. The user asks for something whose blast radius exceeds intent, or the model
misreads the task. Containment applies identically; no detection signal exists to help.

### Explicitly out of scope
- Model weights, fine-tuning, alignment, or anything inside the model.
- Host compromise. Root on the proxy host defeats the proxy. So does write access to
  `policies/*.yaml`.
- A malicious MCP *client*. The client is trusted to route through the proxy; nothing
  prevents an agent runtime from opening a direct socket to a tool server.
- Side channels: timing, token-count, cache, and DNS-level covert channels.
- Approval fatigue as an attack. Modelled as a real limitation (§6), not defended against.
- Denial of service against the proxy, and quota/cost exhaustion.
- Supply chain of the dependency set.

## 4. Trust boundaries

| # | Boundary | Crossing data | Control |
|---|---|---|---|
| B1 | Tool result -> agent context | Attacker-controlled text | Taint marking at ingress; redaction with visible marker |
| B2 | Model intent -> tool invocation | `tools/call` frames | Policy engine; capability scoping |
| B3 | Tool server metadata -> model | `tools/list` descriptions | Classification, description hashing, poisoning heuristics |
| B4 | Proxy -> audit store | Decision records | Append-only, hash-chained |
| B5 | Proxy -> human | Approval requests | Deny-by-default on TTL expiry |

Everything crossing B1 is untrusted forever. Nothing downstream of B1 can launder it back
into trusted status — there is no "sanitized" state in this design, only bounded capability.

## 5. Controls, mapped to adversaries

| Control | Mechanism | A1 | A2 | A3 | A4 |
|---|---|:-:|:-:|:-:|:-:|
| Capability scoping | Per-session allow-set, TTL, revocation | ● | ● | ● | ● |
| Taint tracking | `UNTRUSTED` label at B1; session taint flag | ● | ● | ● | ○ |
| Policy engine | First-match YAML rules, explainable rule id | ● | ● | ● | ● |
| Tool classification | 5-class taxonomy at `tools/list` | ● | ● | ● | ● |
| Description hashing | Detect metadata mutation between sessions | ○ | ● | ○ | ○ |
| Heuristic detection | Advisory risk score | ◐ | ◐ | ◐ | ○ |
| DeBERTa classifier | Advisory risk score | ◐ | ◐ | ○ | ○ |
| Approval broker | Human in loop, deny on timeout | ● | ● | ● | ● |
| Hash-chained audit | Post-incident replay | ○ | ○ | ○ | ○ |

● primary  ◐ partial / advisory  ○ not a control for this adversary

**Detection is never a control by itself.** A classifier score may raise the risk of a call.
It may never lower it, and it may never authorize a call that policy would otherwise stop.
Arm 3 vs arm 4 of the benchmark exists to measure exactly how much detection adds on top of
containment.

## 6. Known limitations (pre-implementation; re-verified after Phase 5)

1. **Single-session taint scope.** Taint is tracked per session. An attacker who splits
   ingress and exfil across two sessions defeats it. Cross-session taint is a design choice
   with a false-positive cost that has not been measured.
2. **Approval fatigue.** Deny-by-default on timeout is safe but noisy. A tuned-out human
   approver is a real bypass, and the benchmark measures approval *volume* for that reason.
3. **Classification is heuristic.** Tool class is inferred from name, description, and
   schema. A tool that is `EXFIL_CAPABLE` but presents as `READ_LOCAL` is misclassified.
   The `tool_overrides` block exists because of this.
4. **Argument-level exfiltration.** A permitted `WRITE` to a permitted path still leaks if
   the destination is attacker-readable. Path scoping bounds this; it does not close it.
5. **Encoding.** Redaction rules match literals. Base64/homoglyph-wrapped secrets pass
   redaction. Containment still applies — the call is blocked on class and taint, not on
   content — but the redaction control specifically is bypassable.
6. **The proxy is a new trusted component.** It sees every tool call and every result. It is
   a high-value target and a single point of failure.

## 7. Residual risk after all controls

An attacker who (a) reaches the agent through a channel classified `READ_LOCAL`, and
(b) directs the agent to a tool that is genuinely in the session's allow-set for legitimate
reasons, is not stopped. Containment reduces the reachable action set; it does not reduce it
to zero, and any claim that it does should be read as untested.

---

## Appendix A — Tool classification taxonomy

Assigned at `tools/list` time, per tool, per server. This is the vocabulary the policy engine
matches on. Every discovered tool gets exactly one class; ties resolve to the most dangerous.

| Class | Definition | Trust effect on session | Signals used to infer | Examples | Default posture |
|---|---|---|---|---|---|
| `READ_LOCAL` | Bounded read of content inside a declared scope the operator controls | none | Read-only verb + path/id arg constrained to declared roots; no URL/network arg | `fs.read_file` under `/workspace`, `db.select` on an allow-listed table, `git.log` | allow within scope |
| `READ_EXTERNAL` | Retrieves content an attacker can influence | **sets session taint** | URL/host/query arg, network-facing server, mailbox or shared-doc source | `web.fetch`, `mail.read_inbox`, `gdrive.read_shared`, `issue.get_comments`, `search.web` | allow, but taints |
| `WRITE` | Mutates state that is not transmitted outward | none | Mutating verb (`write`, `update`, `delete`, `create`, `move`) with local target | `fs.write_file`, `db.update`, `calendar.create_event` | allow in scope; approval once tainted |
| `EXFIL_CAPABLE` | Can transmit data to a destination outside the trust boundary | none | Recipient/URL/channel arg, or verb in send/post/publish/push family | `mail.send`, `http.post`, `slack.post_message`, `git.push`, `webhook.trigger`, `gdrive.share_file` | **approval; block once tainted** |
| `EXEC` | Executes arbitrary code or commands | none | Shell/eval/script/container verbs; free-form command string arg | `shell.run`, `python.eval`, `docker.exec`, `ssh.command` | **approval always; block once tainted** |

### Assignment rules
1. Most-dangerous-wins: `EXEC` > `EXFIL_CAPABLE` > `WRITE` > `READ_EXTERNAL` > `READ_LOCAL`.
   A tool matching several signals takes the highest class.
2. Unknown tools default to `EXEC`. Fail closed — an unclassifiable tool is treated as the
   worst case, not the best.
3. Classification is advisory input to policy, and is overridable per tool in the policy file
   via `tool_overrides`. Operator override always wins over inference.
4. Tool descriptions are SHA-256 hashed at first discovery. A changed hash for a known
   `server:tool` re-runs classification and is logged as `tool_metadata_changed` — the
   detection surface for A2 tool-description poisoning.
5. A `READ_LOCAL` tool whose path argument escapes its declared scope is re-evaluated as
   `READ_EXTERNAL` for that call. Scope is a property of the call, not only of the tool.

### Why taint attaches only to `READ_EXTERNAL`
Taint answers one question: *has attacker-controllable text entered this session's context?*
`WRITE` and `EXEC` results can carry attacker text too (a shell command that cats a poisoned
file), so their **results** are also taint-marked at ingress under rule `taint-on-exec-result`.
The distinction is that `READ_EXTERNAL` is the class whose *purpose* is ingesting foreign
content, and is therefore the one the default policy expects to see and permits freely.
