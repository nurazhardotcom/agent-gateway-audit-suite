# Client brief - Option C: gated tool calls with tamper-evident records

**One line:** an agent's tool calls are allowed only if the caller, the tool and
the outbound host are explicitly permitted, high-risk actions need a human marker,
each run has a hard call budget, and every verdict lands in a SHA-256 hash chain
that fails loudly if anyone edits the log.

**Shape:** 4 runnable files (one policy, one evaluator, one local inspector, one
test harness), 4 documents, Python 3 standard library only, no third-party
packages, no external services, no API keys, no real data. It runs offline on a
laptop.

## The control set, and where each one lives

| # | Control | Implemented by | Proven by `./verify.sh` |
| --- | --- | --- | --- |
| 1 | Default-deny callers and roles | `policy.json` `callers`/`roles`; both grants must pass | (b) unknown, disabled and role-less callers all `DENY` |
| 2 | Allowlisted tools only | `policy.json` `tools` + per-caller and per-role grants | (b) `shell.exec` denied for a valid caller |
| 3 | Default-deny outbound egress | `policy.json` `egress.hosts` / ports / schemes, plus per-tool targets | (c) unlisted host, closed port, wrong-tool host, cloud metadata all `DENY` |
| 4 | Explicit HITL / high-risk markers | `hitl_required` / `risk: high` needs `hitl.approved: true` | (e) `refund.issue` denied without the marker, allowed with it |
| 5 | Per-run call cap | `max_calls_per_run`, counted from the ledger per `run_id` | (f) 6 calls against a cap of 5 -> 5 allow, 1 cap deny |
| 6 | Pre-execution decision | `gateway.py evaluate` returns a verdict before anything runs | (a), (b), (c) all decide before execution |
| 7 | Append-only hash-chained audit | `prev_hash` -> `entry_hash`, `SHA-256`, `fsync` per record | (d) intact = `OK`; edited field and reordered records = `FAIL` |
| 8 | Reproducibility | pure `evaluate()`, pinnable clock | (g) two runs byte-identical |
| 9 | Local-only inspection | `127.0.0.1` bind, loopback `Host` check, no writes | (h) bind, routes, rebinding guard, simulation appends nothing |
| 10 | Synthetic data only | `*.example.internal`, invented callers/tools | (i) no key-shaped strings, no e-mail addresses, no routable hosts |

## What a decision record contains

One JSON line per call: sequence number, UTC timestamp, run id, call index,
decision, every reason code, caller and role, tool and risk, HITL state, the
judged egress host/port/scheme, a **digest** of the arguments (not the arguments
themselves), the binding call cap, the **SHA-256 of the policy that decided**, the
previous hash, and this record's hash.

That is enough to answer, later and without the agent's cooperation: *which
policy, which caller, which tool, which host, who approved, and was the record
altered afterwards?*

## Evidence bundle for a review

```sh
cd agent-gateway-audit-suite
./verify.sh                          # full harness, every check printed
python3 gateway.py summary           # the policy as the engine sees it
python3 gateway.py verify --json     # chain verdict + tip hash to publish
python3 gui_server.py                # http://127.0.0.1:8765 for a live walk-through
```

`./verify.sh` exit code 0 is the acceptance gate: it runs from scratch, prints
each verdict, and prints the record blocks it judged.

## Honest scope

- **It decides; it does not intercept.** This is a policy decision point plus an
  evidence ledger. Enforcement at the socket needs a proxy, an SDK wrapper or a
  service mesh in front of the tool. If a caller ignores the verdict, the
  ledger still records the request - but the call happened.
- **Truncation of the tail is not detectable without an external anchor.** The
  chain catches edits, reordering and mid-file deletion. Publishing the tip hash
  (a ticket, a signed tag, another log) closes that gap; it is a five-minute
  operational habit, not a code change.
- **A full rewrite verifies.** Anyone who recomputes every hash produces a valid
  chain. Hash chaining is tamper *evidence* under a stated assumption, not
  cryptographic proof against a writer with full control of the file.
- **Single writer per ledger file.** Concurrent appends need locking; this suite
  is a single-process reference implementation.
- **Caller identity is claimed, not authenticated.** `caller` is a string the
  agent sends. Bind it to a real identity (mTLS certificate, workload token,
  OIDC subject) before trusting it in production - the decision logic does not
  change, only where `caller` comes from.

## Cost and footprint

- Runtime: no daemon, no database, no queue. `evaluate` is one process per call
  (or one batch process), ~30 ms including interpreter start.
- Storage: one JSONL line per decision, roughly 700-900 bytes.
- Dependencies: none beyond CPython 3.8+ and a POSIX shell.

## Natural next steps (not included)

1. Anchor the tip hash per release, so truncation becomes visible.
2. Bind `caller` to a workload identity instead of a self-declared string.
3. Wrap the caller in an SDK that refuses to run a tool on `DENY` and logs the
   `entry_hash` it was given.
4. Move `policy.json` to a signed bundle loaded by the same validator, so policy
   changes are as auditable as decisions.
