# Runbook - Option C agent gateway

Everything here runs with `python3` (3.8+) and a POSIX shell. No install step,
no packages, no service manager, no network.

## 1. First run (30 seconds)

```sh
cd agent-gateway-audit-suite
chmod +x verify.sh          # already executable in the delivered tree
./verify.sh
```

Expected tail:

```text
 RESULT: 32 passed, 0 failed (of 32 checks)
VERDICT: PASS - Option C suite verified from scratch
```

`verify.sh` works in a private `mktemp -d` directory and deletes it on exit, so
it leaves nothing behind and never touches `policy.json`. If it fails, see §8.

## 2. Decide a call

```sh
python3 gateway.py evaluate --run-id run-0001 --call call.json
```

`call.json`:

```json
{"caller": "agent-planner",
 "tool": "kb.search",
 "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"},
 "args": {"query": "synthetic"}}
```

- Omit `"egress"` for a local-only tool such as `clock.now`.
- Add `"hitl": {"approved": true, "approver": "operator-7"}` for `refund.issue`
  or `mail.send`.
- Exit code: `0` decision recorded, `1` only with `--expect` mismatch, `2` policy
  or usage error. A **DENY is a successful evaluation** (exit 0) - the verdict is
  the product, not the exit code.

Useful flags:

| Flag | Effect |
| --- | --- |
| `--now 2026-01-01T00:00:00.000Z` | Pin the clock - makes the run reproducible byte for byte. |
| `--expect allow` / `deny` | Exit 1 unless the decision matches; for CI and demos. |
| `--no-write` | Decide without appending (dry run). |
| `--json` | Print the full record instead of the human block. |
| `--audit PATH` | Choose the ledger (default `./audit.jsonl`). |
| `--policy PATH` | Choose the policy file. |

Batch (one process, one run id, cap applied across the whole list):

```sh
python3 gateway.py batch --run-id run-0002 --file batch.json
```

`batch.json` is either a JSON list of calls or `{"run_id": "...", "calls": [...]}`.

## 3. Read a decision

```text
DECISION: DENY
REASONS: hitl_approval_required, tool_not_granted_to_caller
CALLER: agent-planner (role=planner)
TOOL: refund.issue (risk=high)
EGRESS: payments.example.internal:443 (https)
HITL: required=True approved=False
RUN: run-a call 2/5
```

Read `REASONS` left to right, then fix **the call** (grant, host, approval) or
**the policy** (§5) - never the log. `ARCHITECTURE.md` has the full reason table.

## 4. Verify the ledger

```sh
python3 gateway.py verify --audit audit.jsonl          # human output
python3 gateway.py verify --audit audit.jsonl --json   # machine output
```

- `CHAIN: OK` + exit 0 -> every record is byte-intact and in sequence.
- `CHAIN: FAIL` + exit 1 -> `FIRST_BAD: line=… seq=… reason=…` names the first
  broken record. Reasons: `entry_hash_mismatch`, `prev_hash_break`,
  `sequence_gap`, `unparsable_record`, `missing_entry_hash`.

Run this after every batch, and before you hand evidence to anyone.

## 5. Change the policy

Edit `policy.json`, then `python3 gateway.py summary` to see it as the engine
sees it. The inspector reloads on file mtime, so a running `gui_server.py`
picks the change up on the next request.

**Add a caller**: add to `roles` if the role is new, then to `callers` with
`role`, `enabled`, and the exact tool list. A grant must also exist on the role.

**Add a tool**: add to `tools` with `risk`, `hitl_required`, and
`egress_targets` (`["host:port"]`, or `[]` for local-only). Every host in
`egress_targets` must already exist in `egress.hosts`, then grant the tool to
the role and to the caller.

**Add an outbound host**: add to `egress.hosts` with `ports` and `schemes`, and
make sure each port is in `global_allowed_ports` and each scheme in
`global_allowed_schemes`.

**Tighten the cap**: lower `max_calls_per_run`. Every evaluated call - allowed or
denied - consumes a slot, so a spamming caller burns its own budget.

**Off-board a caller**: set `"enabled": false` rather than deleting it, so old
ledger rows still resolve to a known caller.

Validation is strict on purpose: exactly one `"default_decision"` of `"deny"`
(and the same under `egress`), a positive integer cap, roles that exist, tools
that are declared, hosts that are listed. A bad policy exits 2 with the reason.

## 6. Run the inspector

```sh
python3 gui_server.py                          # http://127.0.0.1:8765
python3 gui_server.py --port 9000             # explicit port
GATEWAY_GUI_PORT=9000 python3 gui_server.py   # env var
python3 gui_server.py --policy ../other/policy.json --audit ../other/audit.jsonl
```

It prints the bound URL and the resolved paths, opens no browser, and writes
nothing. Open the URL yourself. Stop it with Ctrl-C.

Pages: `/` (policy + chain + ledger + simulation form), `/simulate` (result of a
simulated call), `/api/policy`, `/api/verify`, `/api/audit`, `/api/simulate`,
`/healthz`.

- **Port already in use**: pick another with `--port`. `--port 0` binds a free
  port and prints it.
- **Refuses to start**: it only binds loopback; `--host` must be `127.0.0.1` or
  `localhost`. A policy error is reported before binding.
- **Simulation**: type anything - an unknown caller, an unknown tool, a host that
  is not allowlisted - and the panel shows the decision and every reason. Nothing
  is appended; the panel says so.

## 7. Operations calendar

| When | Do |
| --- | --- |
| Before a demo or handover | `./verify.sh` (expects `RESULT: 32 passed, 0 failed`) |
| After any `policy.json` change | `python3 gateway.py summary` and one `--expect deny` probe |
| After each agent run | `python3 gateway.py verify --audit audit.jsonl` |
| Weekly / per release | Publish the tip hash (`verify --json`) somewhere outside the file |
| Before rotating the ledger | Record the tip hash, then archive the file (§9) |

## 8. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `POLICY ERROR: policy must be default-deny` | `default_decision` is not `deny` | Set `"default_decision": "deny"` (and under `egress`). |
| `POLICY ERROR: caller … grants undeclared tool` | Typo in a grant | Fix the name or declare the tool. |
| `POLICY ERROR: tool … targets host … absent from egress.hosts` | Tool points at an unlisted host | Add the host, or fix the target. |
| Everything denies with `caller_not_allowlisted` | Caller name case or spelling | Compare with `gateway.py summary`. |
| `egress_required_by_tool` | Tool has targets, call sent no `egress` | Add the declared host and port. |
| `run_call_cap_exceeded` | Run id reused across batches | Use a new `--run-id`, or raise the cap. |
| `verify.sh` fails at (h) | Port race or a stray server | Re-run; `--port 0` is used, so a stale process is the usual suspect. |
| `CHAIN: FAIL` after your own edit | Someone edited history, or a partial write | See §9. |

## 9. Ledger hygiene and repair

- **Never edit `audit.jsonl` in place.** Append only; one line per decision.
- **Archiving is a copy, not a rewrite**: copy the file, record its tip hash,
  then start a fresh ledger for a new period. Say so in the handover note.
- **If the chain fails**, treat the file as evidence, not as something to fix:
  `cp audit.jsonl audit.broken.jsonl`, note `FIRST_BAD`, then start a new
  ledger. Recomputing hashes to "repair" it destroys exactly the property the
  chain exists to provide.
- **If you must continue after a break**, the gateway links new records to the
  last stored `entry_hash` on disk, so the tail stays continuous with what was
  there. Verification still fails for the whole file - correctly.
- **Anchor the tip** (`python3 gateway.py verify --json` -> `tip`) outside the
  file if you need truncation to be detectable. Without an anchor it is not.

## 10. Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Decision recorded / chain intact / all checks passed / `--expect` met. |
| 1 | `verify.sh` check failed, chain verification failed, or `--expect` mismatch. |
| 2 | Usage error, unreadable or invalid policy, out-of-range port. |
