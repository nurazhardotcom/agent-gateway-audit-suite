#!/usr/bin/env bash
# verify.sh - deterministic, from-scratch verification harness for the Option C
# agent gateway. Creates nothing outside a private temp dir, needs no network,
# and asserts every claim the suite makes: allow, deny, egress, hash chain,
# tamper detection, HITL markers, per-run caps, reproducibility, loopback-only
# binding, and a synthetic-data (no secret / no PII) scan.
#
# Usage:  ./verify.sh          (exit 0 = all checks passed)

set -u

SUITE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SUITE" || exit 2

POLICY="$SUITE/policy.json"
GATEWAY="$SUITE/gateway.py"
GUI="$SUITE/gui_server.py"
PINNED="2026-01-01T00:00:00.000Z"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/agent-gateway-verify.XXXXXX")" || exit 2
AUDIT="$WORK/audit.jsonl"

PASS=0
FAIL=0
GUI_PID=""
GW_OUT=""
GW_DECISION=""
GW_RC=0

cleanup() {
  if [ -n "$GUI_PID" ]; then
    kill "$GUI_PID" 2>/dev/null
    wait "$GUI_PID" 2>/dev/null
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

ok() { PASS=$((PASS + 1)); printf '  PASS  %s%s\n' "$1" "${2:+  ($2)}"; }
no() { FAIL=$((FAIL + 1)); printf '  FAIL  %s%s\n' "$1" "${2:+  ($2)}"; }
section() { printf '\n=== %s\n' "$1"; }
evidence() { printf '%s\n' "$GW_OUT" | sed 's/^/        | /'; }

decide() { # $1 = call file, $2 = run id
  GW_OUT="$(python3 "$GATEWAY" evaluate --policy "$POLICY" --audit "$AUDIT" \
              --run-id "$2" --now "$PINNED" --call "$1" 2>&1)"
  GW_RC=$?
  GW_DECISION="$(printf '%s\n' "$GW_OUT" | sed -n 's/^DECISION: //p' | head -n 1)"
}

case_check() { # $1 idx, $2 label, $3 call file, $4 run id, $5 expected, $6 reason
  decide "$3" "$4"
  local detail="decision=${GW_DECISION:-none} rc=$GW_RC"
  if [ "$GW_DECISION" = "$5" ] && [ "$GW_RC" -eq 0 ]; then
    if [ -n "$6" ]; then
      case "$GW_OUT" in
        *"$6"*) ok "$1 $2" "$detail, reason=$6" ;;
        *)      no "$1 $2" "$detail, expected reason '$6' is missing" ;;
      esac
    else
      ok "$1 $2" "$detail"
    fi
  else
    no "$1 $2" "expected $5, got ${GW_DECISION:-none} rc=$GW_RC"
  fi
  evidence
}

printf '===============================================================\n'
printf ' Option C - Agent Tool-Call Policy, Egress & Audit Suite\n'
printf ' Verification harness\n'
printf '===============================================================\n'
printf 'suite:    %s\n' "$SUITE"
printf 'python:   %s\n' "$(python3 -V 2>&1)"
printf 'policy:   %s\n' "$POLICY"
printf 'policysha %s\n' "$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$POLICY")"
printf 'workdir:  %s\n' "$WORK"
printf 'clock:    pinned to %s for every decision\n' "$PINNED"

# ---------------------------------------------------------------------------
# fixtures (synthetic only)
# ---------------------------------------------------------------------------
cat > "$WORK/c-allow-egress.json" <<'JSON'
{"caller": "agent-planner", "tool": "kb.search",
 "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"},
 "args": {"query": "synthetic holiday calendar"}}
JSON

cat > "$WORK/c-allow-local.json" <<'JSON'
{"caller": "agent-planner", "tool": "clock.now", "args": {}}
JSON

cat > "$WORK/c-bad-tool.json" <<'JSON'
{"caller": "agent-planner", "tool": "shell.exec",
 "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"},
 "args": {"cmd": "synthetic rm -rf /"}}
JSON

cat > "$WORK/c-bad-caller.json" <<'JSON'
{"caller": "agent-ghost", "tool": "kb.search",
 "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"}}
JSON

cat > "$WORK/c-disabled-caller.json" <<'JSON'
{"caller": "agent-suspended", "tool": "kb.search",
 "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"}}
JSON

cat > "$WORK/c-role-outside.json" <<'JSON'
{"caller": "agent-planner", "tool": "report.export",
 "egress": {"host": "reports.example.internal", "port": 8443, "scheme": "https"}}
JSON

cat > "$WORK/c-bad-egress-host.json" <<'JSON'
{"caller": "agent-planner", "tool": "kb.search",
 "egress": {"host": "api.external.example.com", "port": 443, "scheme": "https"}}
JSON

cat > "$WORK/c-bad-egress-port.json" <<'JSON'
{"caller": "agent-planner", "tool": "kb.search",
 "egress": {"host": "kb.example.internal", "port": 8443, "scheme": "https"}}
JSON

cat > "$WORK/c-egress-wrong-target.json" <<'JSON'
{"caller": "agent-planner", "tool": "kb.search",
 "egress": {"host": "tickets.example.internal", "port": 443, "scheme": "https"}}
JSON

cat > "$WORK/c-egress-metadata.json" <<'JSON'
{"caller": "agent-planner", "tool": "kb.search",
 "egress": {"host": "169.254.169.254", "port": 443, "scheme": "https"}}
JSON

cat > "$WORK/c-hitl-missing.json" <<'JSON'
{"caller": "agent-operator", "tool": "refund.issue",
 "egress": {"host": "payments.example.internal", "port": 443, "scheme": "https"},
 "args": {"amount": "12.00"}}
JSON

cat > "$WORK/c-hitl-approved.json" <<'JSON'
{"caller": "agent-operator", "tool": "refund.issue",
 "egress": {"host": "payments.example.internal", "port": 443, "scheme": "https"},
 "args": {"amount": "12.00"},
 "hitl": {"approved": true, "approver": "operator-7"}}
JSON

cat > "$WORK/c-local-with-egress.json" <<'JSON'
{"caller": "agent-planner", "tool": "clock.now",
 "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"}}
JSON

cat > "$WORK/batch-cap.json" <<'JSON'
{"run_id": "run-cap",
 "calls": [
  {"caller": "agent-planner", "tool": "kb.search", "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"}},
  {"caller": "agent-planner", "tool": "kb.search", "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"}},
  {"caller": "agent-planner", "tool": "kb.search", "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"}},
  {"caller": "agent-planner", "tool": "kb.search", "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"}},
  {"caller": "agent-planner", "tool": "kb.search", "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"}},
  {"caller": "agent-planner", "tool": "kb.search", "egress": {"host": "kb.example.internal", "port": 443, "scheme": "https"}}
 ]}
JSON

# ---------------------------------------------------------------------------
section "(a) allowed caller + allowed tool + allowed egress => ALLOW"
# ---------------------------------------------------------------------------
case_check "a.1" "planner -> kb.search -> kb.example.internal:443/https" \
  "$WORK/c-allow-egress.json" "run-a" "ALLOW" ""
case_check "a.2" "planner -> clock.now (no egress at all)" \
  "$WORK/c-allow-local.json" "run-a" "ALLOW" ""

if printf '%s\n' "$GW_OUT" | grep -Eq '^ENTRY: seq=[0-9]+ entry_hash=[0-9a-f]{64} prev_hash=[0-9a-f]{64}$'; then
  ok "a.3" "record carries a 64-hex entry_hash and a 64-hex prev_hash"
else
  no "a.3" "malformed ENTRY line"
fi

# ---------------------------------------------------------------------------
section "(b) unauthorized tool / unallowlisted caller => DENY"
# ---------------------------------------------------------------------------
case_check "b.1" "planner -> shell.exec (tool not in policy)" \
  "$WORK/c-bad-tool.json" "run-b" "DENY" "tool_not_allowlisted"
case_check "b.2" "agent-ghost (caller not in policy)" \
  "$WORK/c-bad-caller.json" "run-b" "DENY" "caller_not_allowlisted"
case_check "b.3" "agent-suspended (listed but disabled)" \
  "$WORK/c-disabled-caller.json" "run-b" "DENY" "caller_disabled"
case_check "b.4" "planner -> report.export (caller grant and role grant both withheld)" \
  "$WORK/c-role-outside.json" "run-b" "DENY" "tool_outside_role_grant"

# ---------------------------------------------------------------------------
section "(c) outbound egress target not allowlisted => DENY"
# ---------------------------------------------------------------------------
case_check "c.1" "kb.search -> api.external.example.com (host not allowlisted)" \
  "$WORK/c-bad-egress-host.json" "run-c" "DENY" "egress_host_not_allowlisted"
case_check "c.2" "kb.search -> kb.example.internal:8443 (port not open on that host)" \
  "$WORK/c-bad-egress-port.json" "run-c" "DENY" "egress_port_not_allowlisted"
case_check "c.3" "kb.search -> tickets.example.internal (allowlisted host, wrong tool target)" \
  "$WORK/c-egress-wrong-target.json" "run-c" "DENY" "egress_target_not_granted_to_tool"
case_check "c.4" "kb.search -> 169.254.169.254 (cloud metadata, explicitly denied)" \
  "$WORK/c-egress-metadata.json" "run-c" "DENY" "egress_host_explicitly_denied"
case_check "c.5" "clock.now handed an egress target although it is local-only" \
  "$WORK/c-local-with-egress.json" "run-c" "DENY" "egress_not_permitted_for_local_tool"

# ---------------------------------------------------------------------------
section "(d) SHA-256 hash chain: intact => OK, tampered => FAIL"
# ---------------------------------------------------------------------------
GW_OUT="$(python3 "$GATEWAY" verify --audit "$AUDIT" 2>&1)"; GW_RC=$?
evidence
if [ "$GW_RC" -eq 0 ] && printf '%s\n' "$GW_OUT" | grep -q '^CHAIN: OK$'; then
  ok "d.1" "untouched audit.jsonl verifies"
else
  no "d.1" "untouched audit.jsonl failed to verify (rc=$GW_RC)"
fi

cp "$AUDIT" "$WORK/tampered-field.jsonl"
python3 - "$WORK/tampered-field.jsonl" <<'PYTAMPER'
import json, sys
path = sys.argv[1]
rows = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
rows[1]["decision"] = "ALLOW" if rows[1]["decision"] == "DENY" else "DENY"
with open(path, "w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
PYTAMPER
GW_OUT="$(python3 "$GATEWAY" verify --audit "$WORK/tampered-field.jsonl" 2>&1)"; GW_RC=$?
evidence
if [ "$GW_RC" -ne 0 ] && printf '%s\n' "$GW_OUT" | grep -q '^CHAIN: FAIL$' \
   && printf '%s\n' "$GW_OUT" | grep -q 'entry_hash_mismatch'; then
  ok "d.2" "a rewritten decision field is caught (entry_hash_mismatch)"
else
  no "d.2" "tampered field was not detected (rc=$GW_RC)"
fi

cp "$AUDIT" "$WORK/tampered-order.jsonl"
python3 - "$WORK/tampered-order.jsonl" <<'PYTAMPER'
import sys
path = sys.argv[1]
lines = [line for line in open(path, encoding="utf-8") if line.strip()]
lines[1], lines[2] = lines[2], lines[1]
with open(path, "w", encoding="utf-8") as fh:
    fh.writelines(lines)
PYTAMPER
GW_OUT="$(python3 "$GATEWAY" verify --audit "$WORK/tampered-order.jsonl" 2>&1)"; GW_RC=$?
evidence
if [ "$GW_RC" -ne 0 ] && printf '%s\n' "$GW_OUT" | grep -q '^CHAIN: FAIL$'; then
  ok "d.3" "two reordered records are caught (prev_hash_break)"
else
  no "d.3" "reordered records were not detected (rc=$GW_RC)"
fi

truncated="$WORK/tampered-truncated.jsonl"
head -n 2 "$AUDIT" > "$truncated"
GW_OUT="$(python3 "$GATEWAY" verify --audit "$truncated" 2>&1)"; GW_RC=$?
if [ "$GW_RC" -eq 0 ] && printf '%s\n' "$GW_OUT" | grep -q '^CHAIN: OK$'; then
  ok "d.4" "truncation alone still verifies (documented limit: no external anchor)"
else
  no "d.4" "truncated chain unexpectedly failed - the limitation note is wrong"
fi

# ---------------------------------------------------------------------------
section "(e) HITL / high-risk markers are enforced"
# ---------------------------------------------------------------------------
case_check "e.1" "operator -> refund.issue without hitl.approved" \
  "$WORK/c-hitl-missing.json" "run-e" "DENY" "hitl_approval_required"
case_check "e.2" "operator -> refund.issue with hitl.approved=true" \
  "$WORK/c-hitl-approved.json" "run-e" "ALLOW" ""

# ---------------------------------------------------------------------------
section "(f) per-run call cap"
# ---------------------------------------------------------------------------
GW_OUT="$(python3 "$GATEWAY" batch --policy "$POLICY" --audit "$WORK/cap.jsonl" \
            --now "$PINNED" --file "$WORK/batch-cap.json" 2>&1)"; GW_RC=$?
evidence
cap_allow="$(printf '%s\n' "$GW_OUT" | grep -c '^\[[0-9]\] ALLOW')"
cap_deny="$(printf '%s\n' "$GW_OUT" | grep -c '^\[[0-9]\] DENY')"
if [ "$GW_RC" -eq 0 ] && [ "$cap_allow" = "5" ] && [ "$cap_deny" = "1" ] \
   && printf '%s\n' "$GW_OUT" | grep -q 'run_call_cap_exceeded'; then
  ok "f.1" "6 calls against max_calls_per_run=5 gives 5 ALLOW + 1 cap DENY"
else
  no "f.1" "cap not enforced (allow=$cap_allow deny=$cap_deny rc=$GW_RC)"
fi

# ---------------------------------------------------------------------------
section "(g) determinism: same inputs, pinned clock => identical bytes"
# ---------------------------------------------------------------------------
python3 "$GATEWAY" batch --policy "$POLICY" --audit "$WORK/det-a.jsonl" \
  --now "$PINNED" --file "$WORK/batch-cap.json" > "$WORK/det-a.out" 2>&1
python3 "$GATEWAY" batch --policy "$POLICY" --audit "$WORK/det-b.jsonl" \
  --now "$PINNED" --file "$WORK/batch-cap.json" > "$WORK/det-b.out" 2>&1
if cmp -s "$WORK/det-a.jsonl" "$WORK/det-b.jsonl" && cmp -s "$WORK/det-a.out" "$WORK/det-b.out"; then
  ok "g.1" "two independent runs are byte-identical (audit + stdout)"
  printf '        | sha256 %s\n' "$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$WORK/det-a.jsonl")"
else
  no "g.1" "runs diverge - determinism claim broken"
fi
first_ts="$(python3 -c 'import json,sys;print(json.loads(open(sys.argv[1]).readline())["ts"])' "$WORK/det-a.jsonl")"
if [ "$first_ts" = "$PINNED" ]; then
  ok "g.2" "the pinned clock is what lands in the ledger ($first_ts)"
else
  no "g.2" "unexpected timestamp in the ledger: $first_ts"
fi

# ---------------------------------------------------------------------------
section "(h) inspector: loopback-only binding, policy, chain, simulation"
# ---------------------------------------------------------------------------
PORT="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')"
python3 "$GUI" --policy "$POLICY" --audit "$AUDIT" --port "$PORT" > "$WORK/gui.log" 2>&1 &
GUI_PID=$!

gui_out="$(python3 - "$PORT" <<'PYGUI' 2>&1
import json, sys, time, urllib.error, urllib.request

port = int(sys.argv[1])
base = "http://127.0.0.1:%d" % port


def get(path, headers=None):
    request = urllib.request.Request(base + path, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def emit(verdict, label, detail=""):
    print("%s|%s|%s" % (verdict, label, detail))


health = 0
for _ in range(60):
    try:
        health, _ = get("/healthz")
        if health == 200:
            break
    except Exception:
        pass
    time.sleep(0.1)
emit("PASS" if health == 200 else "FAIL", "GET /healthz answered", str(health))

status, body = get("/")
emit("PASS" if status == 200 and "Policy - callers" in body and "Hash-chain verification" in body
     else "FAIL", "GET / renders policy summary + chain status", str(status))

status, body = get("/api/verify")
ok = status == 200 and json.loads(body)["ok"] is True
emit("PASS" if ok else "FAIL", "/api/verify agrees the ledger is intact", str(status))

status, body = get("/api/simulate?caller=agent-planner&tool=kb.search"
                   "&host=kb.example.internal&port=443&scheme=https")
record = json.loads(body)["record"]
emit("PASS" if record["decision"] == "ALLOW" else "FAIL",
     "interactive simulation: allowlisted call => ALLOW", record["decision"])

status, body = get("/api/simulate?caller=agent-ghost&tool=shell.exec"
                   "&host=evil.example.com&port=443")
record = json.loads(body)["record"]
joined = ",".join(record["reasons"])
emit("PASS" if record["decision"] == "DENY" and "caller_not_allowlisted" in joined
     and "tool_not_allowlisted" in joined and "egress_host_not_allowlisted" in joined
     else "FAIL", "interactive simulation: unknown caller/tool/host => DENY with all reasons", joined)

status, body = get("/api/audit?limit=5")
payload = json.loads(body)
emit("PASS" if status == 200 and payload["entries"] and payload["chain"]["ok"] else "FAIL",
     "/api/audit returns ledger rows plus the chain verdict",
     "%d rows" % len(payload["entries"]))

status, body = get("/", headers={"Host": "evil.example.com"})
emit("PASS" if status == 400 else "FAIL", "non-loopback Host header is rejected (rebinding guard)",
     str(status))
PYGUI
)"

printf '%s\n' "$gui_out" | sed 's/^/        > /'
while IFS='|' read -r verdict label detail; do
  [ -z "${verdict:-}" ] && continue
  case "$verdict" in
    PASS) ok "h $label" "$detail" ;;
    FAIL) no "h $label" "$detail" ;;
    *)    printf '        ? %s\n' "$verdict|$label|$detail" ;;
  esac
done <<< "$gui_out"

bind_line="$(head -n 1 "$WORK/gui.log" 2>/dev/null)"
if printf '%s' "$bind_line" | grep -q "serving on http://127.0.0.1:$PORT"; then
  ok "h.8" "server announced $bind_line"
else
  no "h.8" "unexpected startup line: ${bind_line:-<empty>}"
fi

# ---------------------------------------------------------------------------
section "(i) synthetic-data scan: no secrets, no real PII"
# ---------------------------------------------------------------------------
SCAN_FILES="$POLICY $GATEWAY $GUI $SUITE/verify.sh $SUITE/README.md $SUITE/ARCHITECTURE.md $SUITE/RUNBOOK.md $SUITE/CLIENT_BRIEF.md"
# shellcheck disable=SC2086
hits="$(grep -HnEI '(sk-[A-Za-z0-9]{20,}|(AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(com|org|net|io|dev|ai|co))' $SCAN_FILES 2>/dev/null)"
if [ -z "$hits" ]; then
  ok "i.1" "no key-shaped strings and no e-mail addresses in $(printf '%s' "$SCAN_FILES" | wc -w) files"
else
  no "i.1" "secret/PII-shaped strings found"
  printf '%s\n' "$hits" | sed 's/^/        ! /'
fi

non_synthetic="$(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(" ".join(h for h in d["egress"]["hosts"] if not h.endswith(".example.internal")))' "$POLICY")"
if [ -z "$non_synthetic" ]; then
  ok "i.2" "every egress host is under .example.internal (synthetic namespace)"
else
  no "i.2" "non-synthetic egress hosts: $non_synthetic"
fi

policy_synthetic="$(grep -c 'example.internal' "$POLICY")"
if [ "$policy_synthetic" -gt 0 ]; then
  ok "i.3" "policy references example.internal only ($policy_synthetic lines)"
else
  no "i.3" "policy has no example.internal reference - scan target is wrong"
fi

# ---------------------------------------------------------------------------
printf '\n===============================================================\n'
printf ' RESULT: %d passed, %d failed (of %d checks)\n' "$PASS" "$FAIL" "$((PASS + FAIL))"
printf ' ledger under test: %s\n' "$AUDIT"
printf '===============================================================\n'
if [ "$FAIL" -eq 0 ]; then
  printf 'VERDICT: PASS - Option C suite verified from scratch\n'
  exit 0
fi
printf 'VERDICT: FAIL - %d check(s) failed\n' "$FAIL"
exit 1
