# Architecture - Option C agent gateway

Three processes' worth of responsibility in two files, deliberately separated:

```text
  caller (agent)                     gateway.py                        audit.jsonl
  -------------                     -----------                        ------------
  build call  --- JSON call --->  load policy (validate default-deny)
                                  decide: caller -> role -> tool
                                          -> egress -> HITL -> cap
                                  ALLOW / DENY  +  reasons[]  ---->  one JSONL record
                                                                    prev_hash -> entry_hash
  <------- exit code + record ----                                   (fsync per record)

                                    gui_server.py  ---- reads ---->  policy.json + audit.jsonl
                                    (127.0.0.1 only; never appends, never decides for real)
```

The gateway is a **policy decision point**. It does not proxy, stub, or intercept
the tool call: the caller asks for a verdict, then acts (or does not). That keeps
it dependency-free and testable, and it makes the ledger the durable artifact
rather than the decision.

## Components

| Component | Responsibility | Never does |
| --- | --- | --- |
| `policy.json` | The single source of truth: callers, roles, tools, egress, cap, HITL. | - |
| `Policy` (in `gateway.py`) | Loads and **validates** the policy; default-deny is a load-time invariant. | Accept an inconsistent policy. |
| `evaluate()` | Produces one decision plus a full record. Pure given (policy, call, ledger state, clock). | Call the network, read the call's raw args into the log. |
| `Ledger` | Appends one JSONL line, `fsync`s it, advances the tip. | Rewrite, delete or compact history. |
| `verify_chain()` | Re-walks the file from `GENESIS`, recomputes every hash. | Trust stored hashes; write anything. |
| Handler | Renders policy, ledger and chain verdict; simulates decisions in memory. | Append to the ledger, bind off-loopback, open a browser. |

## Decision order (deterministic, reasons accumulate)

Order is fixed, and every failing layer contributes a reason, so one run shows
everything wrong with a call rather than only the first complaint.

1. **Caller** - present? in `callers`? `enabled` true?
2. **Role** - the caller's declared role exists in `roles`.
3. **Tool** - present? in the tool allowlist? granted to the caller? granted to the role?
4. **Egress** - declared target judged against `egress.denied_hosts`, then
   `egress.hosts` (host, its ports, its schemes), then the global port and
   scheme gates, then the calling tool's own `egress_targets`.
   A tool with no targets is local-only and must declare **no** egress; a tool
   with targets must declare one.
5. **HITL** - `hitl_required: true` or `risk` in `hitl.required_for_risk`
   (`high`) requires `hitl.approved: true`.
6. **Cap** - `used_before >= max_calls_per_run` denies with `run_call_cap_exceeded`.

`decision = DENY` if `reasons` is non-empty, else `ALLOW`. Reasons are
de-duplicated and sorted, so identical inputs produce identical bytes.

## Reason vocabulary

| Code | Layer | Means |
| --- | --- | --- |
| `caller_missing` / `tool_missing` | caller / tool | The call named nothing. |
| `caller_not_allowlisted` | caller | Not a key in `policy.callers`. |
| `caller_disabled` | caller | Present but `enabled: false` - off-boarded, not deleted. |
| `role_not_allowlisted` | role | The caller's role is not in `policy.roles`. |
| `tool_not_allowlisted` | tool | Not a key in `policy.tools`. |
| `tool_not_granted_to_caller` | tool | The role has it, this caller's grant does not. |
| `tool_outside_role_grant` | tool | The caller has it, the role does not. |
| `egress_host_not_allowlisted` | egress | Host absent from `egress.hosts`. |
| `egress_host_explicitly_denied` | egress | Matches `egress.denied_hosts` (exact or `*.suffix`). Wins over nothing - it is reported alongside. |
| `egress_port_not_allowlisted` | egress | Port not open on that host. |
| `egress_port_not_globally_allowed` | egress | Port outside the global gate, even if the host lists it. |
| `egress_scheme_not_allowlisted` | egress | Scheme not in the host's or global scheme list. |
| `egress_target_not_granted_to_tool` | egress | Host and port are allowlisted, but not for *this* tool. |
| `egress_required_by_tool` | tool | The tool declares targets and the call declared none. |
| `egress_not_permitted_for_local_tool` | tool | A local-only tool was handed an egress target. |
| `egress_malformed` / `egress_host_missing` / `egress_port_invalid` | egress | Shapes that cannot be judged are denied, not guessed. |
| `hitl_approval_required` | HITL | High-risk tool without an explicit approval marker. |
| `run_call_cap_exceeded` | cap | This run has spent its budget. |

## Record schema (one line per decision)

```json
{
  "seq": 1,
  "ts": "2026-01-01T00:00:00.000Z",
  "run_id": "run-a",
  "call_index": 1,
  "decision": "ALLOW",
  "reasons": [],
  "caller": "agent-planner",
  "role": "planner",
  "tool": "kb.search",
  "tool_risk": "low",
  "hitl": {"required": false, "approved": false, "approver": null},
  "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"},
  "args": {"digest": "…sha256 of canonical args…", "keys": ["query"]},
  "limits": {"max_calls_per_run": 5, "used_before": 0},
  "policy": {"name": "Option C - Agent Tool-Call Policy", "version": "1.0.0", "digest": "…sha256 of policy.json…"},
  "prev_hash": "0000…0000",
  "entry_hash": "3740…f00c"
}
```

Design notes:

- **Arguments are digested, not stored.** `args.digest` binds the decision to
  the payload; `args.keys` keeps it debuggable. No PII or secrets land in the log.
- **`policy.digest` travels with every record**, so a later reader can tell
  exactly which policy version allowed a call.
- **`limits.used_before`** makes the cap auditable: you can see the slot that
  each decision consumed.

## Hash chain

```text
payload_i    = canonical_json(record_i without "entry_hash")   # sorted keys, no spaces, ASCII
entry_hash_i = SHA256(payload_i)                               # 64 lowercase hex
prev_hash_i  = entry_hash_(i-1),  and 0000…0000 (64 zeros) for i = 1
```

`prev_hash` is part of the hashed payload, so editing any field of any record
breaks its own `entry_hash` **and** the `prev_hash` link of its successor.

`verify_chain()` recomputes from `GENESIS` and stops at the first violation,
reporting `line`, `seq` and a reason:

| Failure | Detected by |
| --- | --- |
| Field edited | `entry_hash_mismatch` |
| Records swapped / inserted / deleted mid-file | `prev_hash_break` or `sequence_gap` |
| Truncated JSON (partial write) | `unparsable_record` |
| Missing hash field | `missing_entry_hash` |

The verifier never trusts the file's own claims: it recomputes every hash and
requires `seq` to be exactly `1..n`.

### What the chain does not prove

Truncation of the tail is invisible without an external anchor: the shortened
file is a valid chain of shorter length (`verify.sh` check `d.4` demonstrates
this on purpose). Recomputing the entire chain is possible for anyone with write
access. Anchor the tip hash outside the file - a ticket comment, a signed git
tag, another system's log - and the chain becomes evidence of *when* it was
intact. Pair with file permissions or append-only storage for resistance.

## Determinism

`evaluate()` is a pure function of `(policy, call, ledger state, clock)`. The
clock is the only impure input, and `--now` pins it. Given the same policy, the
same calls in the same order, and a pinned clock, two runs produce
**byte-identical** `audit.jsonl` and identical stdout - asserted by `verify.sh`
(g). That is what makes a denial reproducible in front of a client or an auditor.

## Inspector (`gui_server.py`)

| Route | Purpose |
| --- | --- |
| `GET /` | Policy summary (callers, roles, tools, egress hosts), chain verdict, audit table, simulation form. |
| `GET /?decision=DENY&run=run-0001&limit=50` | Filtered ledger view. |
| `GET/POST /simulate` | HTML simulation result: decision, reasons, and the record that *would* be appended. |
| `GET /api/policy` | Policy summary as JSON (includes `policy.json` SHA-256). |
| `GET /api/verify` | Chain report as JSON. |
| `GET /api/audit` | Last N records plus the chain verdict. |
| `GET/POST /api/simulate` | JSON in, decision record out; `audit_appended: false`. |
| `GET /healthz` | Liveness with the resolved policy and audit paths. |

Binding and safety:

- Binds `127.0.0.1` only; `--host` accepts `127.0.0.1` or `localhost`, anything
  else is refused at startup.
- Rejects requests whose `Host` header is not loopback (DNS-rebinding guard).
- `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`.
- All rendered strings are HTML-escaped; the only raw HTML is server-built
  badges and tables.
- Simulation evaluates with no ledger and `commit=False`: the record is hashed
  but never appended. Every simulation page says so, and `verify.sh` proves it.

## Policy validation (why a typo cannot widen access)

`Policy._validate()` refuses to load a policy that is not default-deny, whose
egress default is not deny, whose `max_calls_per_run` is not a positive integer,
whose callers name unknown roles, whose grants name undeclared tools, or whose
tool targets point at hosts absent from `egress.hosts`. A broken policy fails
loudly at load (exit 2) instead of silently allowing something.

## Extension points

- **More tools / hosts**: add entries to `policy.json` only; no code change.
- **New risk tier**: `hitl.required_for_risk` accepts any list of `risk` values.
- **Different decision source**: `evaluate()` takes a `Policy` object, so an
  alternate loader (signed policy bundle, fetched-from-API cache) plugs in
  without touching decision logic.
- **External anchoring**: read the tip from `gateway.py verify --json` and
  publish it wherever your auditors look.
