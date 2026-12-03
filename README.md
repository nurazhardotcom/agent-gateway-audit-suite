# Option C - Agent Tool-Call Policy, Egress & Hash-Chained Audit Suite

A small, self-contained reference implementation of the Option C control set for
autonomous agents: **every tool call is judged before it runs, and every verdict
is written to a tamper-evident ledger.**

- Python 3 standard library only. No third-party packages, no virtualenv, no build step.
- Zero network calls: the gateway judges egress, the caller performs it.
- Zero real data: every host is under `example.internal`, every caller name is synthetic.
- Every claim in this file is asserted by `./verify.sh` and printed with a PASS line.

## The problem it answers

An agent with tool access is an identity with network reach. Three questions have
to be answerable, in order, before a tool runs, and again months later:

1. **Who is calling?** Default-deny on callers and on their roles.
2. **May they call this tool, to this host and port?** Default-deny on tools and on outbound egress.
3. **Can you prove afterwards that the record was not edited?** SHA-256 hash chain, verified on demand.

Plus two guardrails that keep an autonomous loop from running away: explicit
**HITL / high-risk markers** and a **per-run call cap**.

## Files

| File | Role |
| --- | --- |
| `policy.json` | The whole policy: default-deny callers/roles, allowlisted tools, egress hosts+ports, per-run cap, HITL markers. |
| `gateway.py` | Deterministic pre-execution evaluator. Decides, appends one hash-chained JSONL record, verifies the chain. CLI: `evaluate`, `batch`, `verify`, `summary`. |
| `gui_server.py` | Local-only inspector on `127.0.0.1:8765`: policy summary, audit entries, chain verdict, interactive allow/deny simulation. Read-only. |
| `verify.sh` | Deterministic test harness. Runs from scratch in a temp dir, 32 checks, exit 0 = all pass. |
| `ARCHITECTURE.md` | Decision order, reason vocabulary, record schema, hash construction, threat model. |
| `RUNBOOK.md` | How to run it, read a denial, change a rule, repair a ledger. |
| `CLIENT_BRIEF.md` | One-page client-facing summary and control mapping. |

Nothing outside this folder is read or written, except a private temp directory
that `verify.sh` creates and removes.

## Quick start

```sh
cd agent-gateway-audit-suite
./verify.sh                 # 32 checks, prints every verdict and the ledger lines
python3 gateway.py summary  # the active policy, human-readable
```

Decide one call and append it to the ledger:

```sh
python3 gateway.py evaluate --run-id run-0001 \
  --inline '{"caller":"agent-planner","tool":"kb.search",
             "egress":{"host":"kb.example.internal","port":443,"scheme":"https"}}'
```

```text
DECISION: ALLOW
REASONS: -
CALLER: agent-planner (role=planner)
TOOL: kb.search (risk=low)
EGRESS: kb.example.internal:443 (https)
HITL: required=False approved=False
RUN: run-0001 call 1/5
POLICY: v1.0.0 sha256=e7b2a8911df1872c...
ENTRY: seq=1 entry_hash=3740dd96... prev_hash=0000...0000
```

Prove the ledger was not edited:

```sh
python3 gateway.py verify --audit audit.jsonl     # CHAIN: OK, exit 0
```

Open the inspector (local browser, or just `curl` it - the suite opens nothing for you):

```sh
python3 gui_server.py                 # http://127.0.0.1:8765
python3 gui_server.py --port 9000    # or GATEWAY_GUI_PORT=9000
```

## The policy, in one glance

| Layer | Default | Allowlisted in `policy.json` |
| --- | --- | --- |
| Caller | deny | `agent-planner`, `agent-operator`, `agent-reporter`, `agent-suspended` (disabled on purpose) |
| Role | deny | `planner`, `operator`, `reporter` - a call must pass **both** the caller grant and its role grant |
| Tool | deny | `kb.search`, `clock.now`, `ticket.read`, `report.export`, `refund.issue`, `mail.send` |
| Egress host | deny | five `*.example.internal` hosts, each with its own port and scheme |
| Egress port | deny | per host, plus a global `[443, 587, 8443]` gate |
| High risk / HITL | deny | `refund.issue`, `mail.send` need `hitl.approved = true` |
| Run volume | capped | `max_calls_per_run: 5`; every evaluated call consumes a slot |

Reason codes are stable strings, never prose: `caller_not_allowlisted`,
`caller_disabled`, `role_not_allowlisted`, `tool_not_allowlisted`,
`tool_not_granted_to_caller`, `tool_outside_role_grant`,
`egress_host_not_allowlisted`, `egress_port_not_allowlisted`,
`egress_scheme_not_allowlisted`, `egress_target_not_granted_to_tool`,
`egress_host_explicitly_denied`, `egress_required_by_tool`,
`egress_not_permitted_for_local_tool`, `hitl_approval_required`,
`run_call_cap_exceeded`. The full list is in `ARCHITECTURE.md`.

## What `verify.sh` proves

| Section | Claim |
| --- | --- |
| (a) | Allowed caller + allowed tool + allowed egress -> `ALLOW`; record carries 64-hex `entry_hash` and `prev_hash`. |
| (b) | Unknown tool, unknown caller, disabled caller, or a tool outside the role grant -> `DENY`. |
| (c) | Egress to an unlisted host, a closed port, a host open only to a different tool, cloud metadata, or egress on a local-only tool -> `DENY`. |
| (d) | Untouched `audit.jsonl` verifies `CHAIN: OK`; a rewritten decision field or two reordered records each fail with a named reason. |
| (e) | `refund.issue` without `hitl.approved` -> `DENY`; with it -> `ALLOW`. |
| (f) | Six calls against `max_calls_per_run: 5` -> five `ALLOW`, one `run_call_cap_exceeded`. |
| (g) | Two independent runs with a pinned clock are byte-identical (ledger and stdout). |
| (h) | Inspector binds `127.0.0.1` only, rejects a non-loopback `Host` header, reports the same policy and chain verdict, and simulates without writing. |
| (i) | No key-shaped strings, no e-mail addresses, no routable production hostnames anywhere in the suite. |

## Deliberate limits

- **Truncation is not detected without an external anchor.** The chain proves no
  record was edited, reordered or removed from the middle. Chopping off the last
  N records still verifies against its own tail. Anchor the tip hash somewhere
  else (a ticket, a signed tag, another system) if that matters - check `d.4`.
- **The gateway decides; it does not enforce at the socket.** Nothing here can
  stop a caller that ignores the verdict. It is a policy decision point plus
  evidence, which is the honest scope of this suite.
- **A fully rewritten chain verifies.** Anyone who can rewrite the file *and*
  recompute every hash produces a valid chain. Hash chaining gives tamper
  *evidence* under the assumption that the attacker cannot redo the whole file;
  pair it with an external anchor and file permissions for tamper *resistance*.
- **One ledger per file, single-writer.** Concurrent writers need a lock; the
  append is `fsync`ed per record, not transactionally coordinated.

## Synthetic data

Every caller (`agent-planner`...), tool (`kb.search`...), host
(`kb.example.internal`...) and argument value in this suite is invented. There
are no credentials, tokens, keys, account numbers or personal records - a call's
`args` are never logged raw, only their SHA-256 digest and key names.
