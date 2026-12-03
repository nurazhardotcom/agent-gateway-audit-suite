#!/usr/bin/env python3
"""Option C - Agent Tool-Call Policy, Egress & Hash-Chained Audit Gateway.

A dependency-free pre-execution decision point (PDP) for autonomous agent tool
calls. It has three jobs:

  1. decide  - default-deny evaluation of (caller, role, tool, egress, HITL, cap)
  2. record  - append exactly one SHA-256 hash-chained JSONL record per decision
  3. verify  - re-walk the chain and prove no record was edited or reordered

It never performs network I/O: it judges egress, the caller performs it.
Standard library only: argparse, hashlib, json, os, sys, pathlib, datetime.

Exit codes
  0  success, or --expect was met
  1  chain verification failed, or --expect was not met
  2  usage or policy error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64          # the prev_hash of the first record
ALLOW = "ALLOW"
DENY = "DENY"

SUITE_DIR = Path(__file__).resolve().parent
DEFAULT_POLICY = SUITE_DIR / "policy.json"
DEFAULT_AUDIT = SUITE_DIR / "audit.jsonl"


# --------------------------------------------------------------------------
# canonical bytes and hashing
# --------------------------------------------------------------------------

def canonical_json(obj) -> str:
    """Canonical JSON: sorted keys, no insignificant whitespace, ASCII-only."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def utc_stamp(override=None) -> str:
    """UTC timestamp; an --now override makes a run byte-for-byte reproducible."""
    if override:
        return override
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def as_str(value):
    return value if isinstance(value, str) and value.strip() else None


# --------------------------------------------------------------------------
# policy
# --------------------------------------------------------------------------

class PolicyError(Exception):
    """Policy file missing, unparsable, inconsistent, or not default-deny."""


class Policy:
    """The loaded, validated policy. Default-deny is a load-time invariant."""

    def __init__(self, raw, source, digest):
        self.raw = raw
        self.source = source
        self.digest = digest
        self.version = as_str(raw.get("policy_version")) or "0"
        self.name = as_str(raw.get("name")) or "unnamed policy"
        self.decision_default = (as_str(raw.get("default_decision")) or "").lower()
        self.max_calls_per_run = raw.get("max_calls_per_run")
        self.roles = raw.get("roles") or {}
        self.callers = raw.get("callers") or {}
        self.tools = raw.get("tools") or {}
        self.egress = raw.get("egress") or {}
        self.hitl = raw.get("hitl") or {}
        self.denied_risk = {str(r).lower() for r in (self.hitl.get("required_for_risk") or [])}
        self._validate()

    @classmethod
    def load(cls, path) -> "Policy":
        p = Path(path)
        try:
            blob = p.read_bytes()
        except OSError as exc:
            raise PolicyError("cannot read policy %s: %s" % (p, exc)) from exc
        try:
            raw = json.loads(blob.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PolicyError("policy %s is not valid JSON: %s" % (p, exc)) from exc
        if not isinstance(raw, dict):
            raise PolicyError("policy %s must be a JSON object" % (p,))
        return cls(raw, str(p), hashlib.sha256(blob).hexdigest())

    # -- validation -------------------------------------------------------

    def _validate(self) -> None:
        if self.decision_default != "deny":
            raise PolicyError("policy must be default-deny: \"default_decision\": \"deny\"")
        if (self.egress.get("default_decision") or "deny").lower() != "deny":
            raise PolicyError("\"egress.default_decision\" must be \"deny\"")
        cap = self.max_calls_per_run
        if not isinstance(cap, int) or isinstance(cap, bool) or cap < 1:
            raise PolicyError("\"max_calls_per_run\" must be a positive integer")
        for section in ("roles", "callers", "tools"):
            if not isinstance(getattr(self, section), dict):
                raise PolicyError("\"%s\" must be an object" % section)
        hosts = self.egress.get("hosts")
        if not isinstance(hosts, dict):
            raise PolicyError("\"egress.hosts\" must be an object")
        # A typo must never silently widen access: every reference resolves.
        for name, caller in self.callers.items():
            if not isinstance(caller, dict):
                raise PolicyError("caller %r must be an object" % name)
            role = as_str(caller.get("role"))
            if role is None or role not in self.roles:
                raise PolicyError("caller %r names unknown role %r" % (name, role))
            for tool in caller.get("tools") or []:
                if tool not in self.tools:
                    raise PolicyError("caller %r grants undeclared tool %r" % (name, tool))
        for role_name, role in self.roles.items():
            if not isinstance(role, dict):
                raise PolicyError("role %r must be an object" % role_name)
            for tool in role.get("tools") or []:
                if tool not in self.tools:
                    raise PolicyError("role %r grants undeclared tool %r" % (role_name, tool))
        for tool_name, tool in self.tools.items():
            if not isinstance(tool, dict):
                raise PolicyError("tool %r must be an object" % tool_name)
            targets = tool.get("egress_targets")
            if targets is None:
                targets = []
            if not isinstance(targets, list):
                raise PolicyError("tool %r egress_targets must be a list" % tool_name)
            for target in targets:
                if not isinstance(target, str) or ":" not in target:
                    raise PolicyError("tool %r target %r is not host:port" % (tool_name, target))
                host, _, port = target.rpartition(":")
                if host not in hosts:
                    raise PolicyError("tool %r targets host %r absent from egress.hosts" % (tool_name, host))
                if not port.isdigit():
                    raise PolicyError("tool %r target %r has a non-numeric port" % (tool_name, target))

    # -- lookups ----------------------------------------------------------

    def caller(self, name):
        return self.callers.get(name) if isinstance(name, str) else None

    def role(self, name):
        return self.roles.get(name) if isinstance(name, str) else None

    def tool(self, name):
        return self.tools.get(name) if isinstance(name, str) else None

    def summary(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "digest": self.digest,
            "source": self.source,
            "default_decision": self.decision_default,
            "max_calls_per_run": self.max_calls_per_run,
            "roles": {
                n: {"description": (r or {}).get("description", ""),
                    "tools": list((r or {}).get("tools") or [])}
                for n, r in self.roles.items()
            },
            "callers": {
                n: {"role": (c or {}).get("role"),
                    "enabled": bool((c or {}).get("enabled", True)),
                    "tools": list((c or {}).get("tools") or [])}
                for n, c in self.callers.items()
            },
            "tools": {
                n: {"risk": (t or {}).get("risk", "unknown"),
                    "hitl_required": bool((t or {}).get("hitl_required")),
                    "egress_targets": list((t or {}).get("egress_targets") or []),
                    "description": (t or {}).get("description", "")}
                for n, t in self.tools.items()
            },
            "egress": {
                "default_decision": (self.egress.get("default_decision") or "deny"),
                "default_scheme": self.egress.get("default_scheme", "https"),
                "global_allowed_ports": list(self.egress.get("global_allowed_ports") or []),
                "global_allowed_schemes": list(self.egress.get("global_allowed_schemes") or []),
                "hosts": self.egress.get("hosts") or {},
                "denied_hosts": list(self.egress.get("denied_hosts") or []),
            },
            "hitl": {
                "required_for_risk": sorted(self.denied_risk),
                "marker": self.hitl.get("marker", "hitl.approved"),
            },
        }


# --------------------------------------------------------------------------
# hash-chained ledger
# --------------------------------------------------------------------------

def verify_chain(path) -> dict:
    """Re-walk the chain from GENESIS. Never writes. Returns a report dict."""

    p = Path(path)
    report = {
        "path": str(p),
        "ok": True,
        "entries": 0,
        "tip": GENESIS,
        "run_counts": {},
        "first_bad": None,
        "message": "chain intact",
    }
    if not p.exists():
        report.update(ok=False, message="audit file not found",
                      first_bad={"line": 0, "seq": 0, "reason": "missing_file"})
        return report

    prev = GENESIS
    count = 0
    with p.open("r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                report.update(ok=False, entries=count, tip=prev,
                              message="line %d is not JSON: %s" % (lineno, exc.msg),
                              first_bad={"line": lineno, "seq": count + 1, "reason": "unparsable_record"})
                return report
            if not isinstance(entry, dict):
                report.update(ok=False, entries=count, tip=prev,
                              message="line %d is not a JSON object" % lineno,
                              first_bad={"line": lineno, "seq": count + 1, "reason": "not_an_object"})
                return report

            stored = entry.get("entry_hash")
            if not isinstance(stored, str) or len(stored) != 64:
                report.update(ok=False, entries=count, tip=prev,
                              message="line %d has no 64-hex entry_hash" % lineno,
                              first_bad={"line": lineno, "seq": count + 1, "reason": "missing_entry_hash"})
                return report

            payload = {k: v for k, v in entry.items() if k != "entry_hash"}
            recomputed = sha256_text(canonical_json(payload))
            if recomputed != stored:
                report.update(ok=False, entries=count, tip=prev,
                              message="line %d: entry_hash mismatch (stored %s..., recomputed %s...)"
                                      % (lineno, stored[:12], recomputed[:12]),
                              first_bad={"line": lineno, "seq": payload.get("seq"),
                                         "reason": "entry_hash_mismatch"})
                return report
            if payload.get("prev_hash") != prev:
                report.update(ok=False, entries=count, tip=prev,
                              message="line %d: prev_hash does not match the previous entry" % lineno,
                              first_bad={"line": lineno, "seq": payload.get("seq"),
                                         "reason": "prev_hash_break"})
                return report
            if payload.get("seq") != count + 1:
                report.update(ok=False, entries=count, tip=prev,
                              message="line %d: seq %r breaks the 1..n sequence" % (lineno, payload.get("seq")),
                              first_bad={"line": lineno, "seq": payload.get("seq"),
                                         "reason": "sequence_gap"})
                return report

            prev = stored
            count += 1
            run = payload.get("run_id")
            report["run_counts"][run] = report["run_counts"].get(run, 0) + 1

    report.update(entries=count, tip=prev if count else GENESIS)
    return report


class Ledger:
    """Append-only JSONL audit ledger. The tail hash is the chain tip."""

    def __init__(self, path):
        self.path = Path(path)
        state = verify_chain(self.path) if self.path.exists() else None
        if state is None:
            self.tip, self.seq, self.run_counts = GENESIS, 0, {}
        else:
            # Continue from what is on disk even if the chain is broken:
            # new evidence is appended, existing bytes are never rewritten.
            self.tip = state["tip"]
            self.seq = state["entries"]
            self.run_counts = dict(state["run_counts"])

    def append(self, record: dict) -> dict:
        payload = {k: v for k, v in record.items() if k != "entry_hash"}
        record["entry_hash"] = sha256_text(canonical_json(payload))
        line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        self.tip = record["entry_hash"]
        self.seq += 1
        run = record.get("run_id")
        self.run_counts[run] = self.run_counts.get(run, 0) + 1
        return record


# --------------------------------------------------------------------------
# egress evaluation
# --------------------------------------------------------------------------

def _norm(value):
    return value.strip().lower() if isinstance(value, str) else None


def _denied_host(host, patterns):
    """Exact match or '*.suffix' match against egress.denied_hosts."""
    for pattern in patterns or []:
        pat = (pattern or "").strip().lower()
        if not pat:
            continue
        if pat.startswith("*."):
            suffix = pat[1:]
            if host.endswith(suffix) and host != pat[2:]:
                return pat
        elif host == pat:
            return pat
    return None


def check_egress(policy: Policy, egress, tool_name):
    """Judge one declared egress target. Returns (reasons, normalized_egress)."""

    if egress is None:
        return [], None
    if not isinstance(egress, dict):
        return ["egress_malformed"], {"raw": str(egress)}

    rules = policy.egress
    host = _norm(egress.get("host"))
    scheme = _norm(egress.get("scheme")) or _norm(rules.get("default_scheme")) or "https"
    port = egress.get("port")
    normalized = {"host": host, "port": port, "scheme": scheme}
    if not host:
        return ["egress_host_missing"], normalized
    reasons = []

    if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
        reasons.append("egress_port_invalid")
        port = None
        normalized["port"] = egress.get("port")

    if _denied_host(host, rules.get("denied_hosts")):
        reasons.append("egress_host_explicitly_denied")

    allowed_hosts = rules.get("hosts") or {}
    host_rule = allowed_hosts.get(host)
    if host_rule is None:
        reasons.append("egress_host_not_allowlisted")
    else:
        host_ports = host_rule.get("ports") or []
        host_schemes = host_rule.get("schemes") or rules.get("global_allowed_schemes") or []
        if port is not None and port not in host_ports:
            reasons.append("egress_port_not_allowlisted")
        if scheme not in [s.lower() for s in host_schemes]:
            reasons.append("egress_scheme_not_allowlisted")

    if port is not None and port not in (rules.get("global_allowed_ports") or []):
        reasons.append("egress_port_not_globally_allowed")
    if scheme not in [s.lower() for s in (rules.get("global_allowed_schemes") or [])]:
        reasons.append("egress_scheme_not_globally_allowed")

    tool = policy.tool(tool_name)
    if tool is not None and port is not None:
        targets = tool.get("egress_targets") or []
        if targets and "%s:%d" % (host, port) not in [t.lower() for t in targets]:
            reasons.append("egress_target_not_granted_to_tool")

    return reasons, normalized


# --------------------------------------------------------------------------
# evaluation
# --------------------------------------------------------------------------

def evaluate(policy: Policy, call, ledger=None, run_id=None, now=None, commit=True) -> dict:
    """Decide one tool call and (by default) append its audit record.

    Deterministic: the same policy, the same call, the same ledger state and the
    same --now produce the same decision, the same reasons and the same bytes.
    """

    if not isinstance(call, dict):
        raise PolicyError("a call must be a JSON object")

    run_id = as_str(run_id) or as_str(call.get("run_id")) or "run-default"
    reasons = []

    caller_name = as_str(call.get("caller"))
    tool_name = as_str(call.get("tool"))
    caller = policy.caller(caller_name)
    role_name = as_str((caller or {}).get("role"))
    role = policy.role(role_name)
    tool = policy.tool(tool_name)

    # -- caller, role, tool: each layer must pass on its own ---------------
    if caller_name is None:
        reasons.append("caller_missing")
    elif caller is None:
        reasons.append("caller_not_allowlisted")
    elif not caller.get("enabled", True):
        reasons.append("caller_disabled")

    if caller is not None and role is None:
        reasons.append("role_not_allowlisted")

    if tool_name is None:
        reasons.append("tool_missing")
    elif tool is None:
        reasons.append("tool_not_allowlisted")

    if tool is not None and caller is not None:
        if tool_name not in (caller.get("tools") or []):
            reasons.append("tool_not_granted_to_caller")
        if role is not None and tool_name not in (role.get("tools") or []):
            reasons.append("tool_outside_role_grant")

    # -- egress ------------------------------------------------------------
    egress_in = call.get("egress")
    egress_reasons, egress = check_egress(policy, egress_in, tool_name)
    reasons.extend(egress_reasons)

    if tool is not None:
        targets = tool.get("egress_targets") or []
        if targets and egress_in is None:
            reasons.append("egress_required_by_tool")
        if not targets and egress_in is not None:
            reasons.append("egress_not_permitted_for_local_tool")

    # -- HITL / high risk --------------------------------------------------
    risk = str((tool or {}).get("risk") or "unknown").lower()
    hitl_required = bool((tool or {}).get("hitl_required")) or risk in policy.denied_risk
    hitl_in = call.get("hitl") if isinstance(call.get("hitl"), dict) else {}
    approved = bool(hitl_in.get("approved", call.get("hitl_approved", False)))
    approver = as_str(hitl_in.get("approver")) or as_str(call.get("hitl_approver"))
    if hitl_required and not approved:
        reasons.append("hitl_approval_required")

    # -- per-run cap -------------------------------------------------------
    cap = policy.max_calls_per_run
    used = ledger.run_counts.get(run_id, 0) if ledger is not None else 0
    call_index = used + 1
    if used >= cap:
        reasons.append("run_call_cap_exceeded")

    reasons = sorted(set(reasons))

    args = call.get("args")
    record = {
        "seq": 0,                       # assigned at append time
        "ts": utc_stamp(now),
        "run_id": run_id,
        "call_index": call_index,
        "decision": ALLOW if not reasons else DENY,
        "reasons": reasons,
        "caller": caller_name,
        "role": role_name,
        "tool": tool_name,
        "tool_risk": risk,
        "hitl": {"required": hitl_required, "approved": approved, "approver": approver},
        "egress": egress,
        "args": {
            "digest": sha256_text(canonical_json(args)) if args is not None else None,
            "keys": sorted(args.keys()) if isinstance(args, dict) else [],
        },
        "limits": {"max_calls_per_run": cap, "used_before": used},
        "policy": {"name": policy.name, "version": policy.version, "digest": policy.digest},
        "prev_hash": GENESIS,
    }

    if ledger is not None:
        record["prev_hash"] = ledger.tip
        record["seq"] = ledger.seq + 1
        if commit:
            ledger.append(record)
        else:
            record["entry_hash"] = sha256_text(canonical_json(record))
    else:
        record["seq"] = call_index
        record["entry_hash"] = sha256_text(canonical_json(record))

    return record


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------

def fmt_egress(egress) -> str:
    if not egress:
        return "none (local-only)"
    if "raw" in egress:
        return "malformed: %s" % egress["raw"]
    return "%s:%s (%s)" % (egress.get("host"), egress.get("port"), egress.get("scheme"))


def format_record(record: dict) -> str:
    limits = record.get("limits") or {}
    hitl = record.get("hitl") or {}
    lines = [
        "DECISION: %s" % record["decision"],
        "REASONS: %s" % (", ".join(record["reasons"]) if record["reasons"] else "-"),
        "CALLER: %s (role=%s)" % (record["caller"], record["role"]),
        "TOOL: %s (risk=%s)" % (record["tool"], record["tool_risk"]),
        "EGRESS: %s" % fmt_egress(record.get("egress")),
        "HITL: required=%s approved=%s" % (hitl.get("required"), hitl.get("approved")),
        "RUN: %s call %s/%s" % (record["run_id"], record["call_index"], limits.get("max_calls_per_run")),
        "POLICY: v%s sha256=%s..." % (record["policy"]["version"], record["policy"]["digest"][:16]),
        "ENTRY: seq=%s entry_hash=%s prev_hash=%s"
        % (record["seq"], record["entry_hash"], record["prev_hash"]),
    ]
    return "\n".join(lines)


def format_chain(report: dict) -> str:
    lines = [
        "CHAIN: %s" % ("OK" if report["ok"] else "FAIL"),
        "ENTRIES: %d" % report["entries"],
        "TIP: %s" % report["tip"],
        "MESSAGE: %s" % report["message"],
    ]
    bad = report.get("first_bad")
    if bad:
        lines.append("FIRST_BAD: line=%s seq=%s reason=%s"
                     % (bad.get("line"), bad.get("seq"), bad.get("reason")))
    if report.get("run_counts"):
        lines.append("RUNS: %s" % ", ".join("%s=%d" % (k, v) for k, v in sorted(report["run_counts"].items())))
    return "\n".join(lines)


def format_summary(policy: Policy) -> str:
    s = policy.summary()
    out = [
        "POLICY: %s v%s" % (s["name"], s["version"]),
        "SOURCE: %s" % s["source"],
        "SHA256: %s" % s["digest"],
        "DEFAULT: %s   MAX_CALLS_PER_RUN: %s" % (s["default_decision"].upper(), s["max_calls_per_run"]),
        "ROLES: %s" % ", ".join(sorted(s["roles"])),
        "CALLERS:",
    ]
    for name in sorted(s["callers"]):
        c = s["callers"][name]
        out.append("  %-18s role=%-9s enabled=%-5s tools=%s"
                   % (name, c["role"], c["enabled"], ",".join(c["tools"]) or "-"))
    out.append("TOOLS:")
    for name in sorted(s["tools"]):
        t = s["tools"][name]
        out.append("  %-16s risk=%-6s hitl=%-5s egress=%s"
                   % (name, t["risk"], t["hitl_required"], ",".join(t["egress_targets"]) or "none"))
    out.append("EGRESS HOSTS:")
    for host in sorted(s["egress"]["hosts"]):
        rule = s["egress"]["hosts"][host]
        out.append("  %-32s ports=%s schemes=%s"
                   % (host, rule.get("ports"), ",".join(rule.get("schemes") or [])))
    out.append("EGRESS DENIED: %s" % (", ".join(s["egress"]["denied_hosts"]) or "-"))
    out.append("HITL REQUIRED FOR RISK: %s" % (", ".join(s["hitl"]["required_for_risk"]) or "-"))
    return "\n".join(out)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _load_call(args):
    if args.inline:
        try:
            return json.loads(args.inline)
        except json.JSONDecodeError as exc:
            raise PolicyError("--inline is not valid JSON: %s" % exc) from exc
    try:
        return json.loads(Path(args.call).read_text("utf-8"))
    except OSError as exc:
        raise PolicyError("cannot read call file %s: %s" % (args.call, exc)) from exc
    except json.JSONDecodeError as exc:
        raise PolicyError("call file %s is not valid JSON: %s" % (args.call, exc)) from exc


def _common(parser, audit_required=False):
    parser.add_argument("--policy", default=str(DEFAULT_POLICY))
    parser.add_argument("--audit", default=str(DEFAULT_AUDIT))
    parser.add_argument("--run-id", default=None)
    parser.add_argument("--now", default=None,
                        help="pin the timestamp for a reproducible run")
    parser.add_argument("--json", action="store_true", help="emit the record as JSON")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(
        prog="gateway.py",
        description="Option C agent tool-call policy, egress and hash-chained audit gateway.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_eval = sub.add_parser("evaluate", help="decide one call and append its audit record")
    _common(p_eval)
    group = p_eval.add_mutually_exclusive_group(required=True)
    group.add_argument("--call", help="path to a JSON call object")
    group.add_argument("--inline", help="JSON text of the call object")
    p_eval.add_argument("--expect", choices=["allow", "deny"],
                        help="exit 1 unless the decision matches")
    p_eval.add_argument("--no-write", action="store_true", help="decide without appending")

    p_batch = sub.add_parser("batch", help="evaluate a list of calls in order")
    _common(p_batch)
    p_batch.add_argument("--file", required=True,
                         help="JSON list of calls, or {\"run_id\":..., \"calls\":[...]}")
    p_batch.add_argument("--expect", default=None,
                         help="comma-separated expected decisions, in order")

    p_verify = sub.add_parser("verify", help="verify the hash chain of audit.jsonl")
    p_verify.add_argument("--audit", default=str(DEFAULT_AUDIT))
    p_verify.add_argument("--json", action="store_true")

    p_summary = sub.add_parser("summary", help="print the active policy in human form")
    p_summary.add_argument("--policy", default=str(DEFAULT_POLICY))
    p_summary.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "summary":
            policy = Policy.load(args.policy)
            print(json.dumps(policy.summary(), indent=2, sort_keys=True) if args.json
                  else format_summary(policy))
            return 0

        if args.cmd == "verify":
            report = verify_chain(args.audit)
            print(json.dumps(report, indent=2, sort_keys=True) if args.json else format_chain(report))
            return 0 if report["ok"] else 1

        policy = Policy.load(args.policy)

        if args.cmd == "evaluate":
            ledger = None if args.no_write else Ledger(args.audit)
            call = _load_call(args)
            record = evaluate(policy, call, ledger, run_id=args.run_id, now=args.now,
                              commit=not args.no_write)
            if args.json:
                print(json.dumps(record, indent=2, sort_keys=True))
            else:
                print(format_record(record))
                if not args.no_write:
                    print("AUDIT: %s" % args.audit)
            if args.expect and record["decision"].lower() != args.expect:
                print("EXPECTATION: FAIL (expected %s, got %s)"
                      % (args.expect.upper(), record["decision"]))
                return 1
            return 0

        if args.cmd == "batch":
            try:
                raw = json.loads(Path(args.file).read_text("utf-8"))
            except OSError as exc:
                raise PolicyError("cannot read batch file %s: %s" % (args.file, exc)) from exc
            except json.JSONDecodeError as exc:
                raise PolicyError("batch file %s is not valid JSON: %s" % (args.file, exc)) from exc
            if isinstance(raw, dict):
                calls = raw.get("calls")
                default_run = as_str(raw.get("run_id"))
            else:
                calls, default_run = raw, None
            if not isinstance(calls, list):
                raise PolicyError("batch file needs a \"calls\" list")
            ledger = Ledger(args.audit)
            run_id = as_str(args.run_id) or default_run or "run-default"
            decisions = []
            for position, call in enumerate(calls, 1):
                record = evaluate(policy, call, ledger, run_id=run_id, now=args.now)
                decisions.append(record["decision"])
                print("[%d] %-5s caller=%-16s tool=%-14s reasons=%s"
                      % (position, record["decision"], record["caller"], record["tool"],
                         ",".join(record["reasons"]) or "-"))
            print("SUMMARY: %d calls, %d allow, %d deny"
                  % (len(decisions), decisions.count(ALLOW), decisions.count(DENY)))
            if args.expect:
                expected = [x.strip().upper() for x in args.expect.split(",") if x.strip()]
                if expected != decisions:
                    print("EXPECTATION: FAIL (expected %s)" % ",".join(expected))
                    return 1
            return 0

    except PolicyError as exc:
        print("POLICY ERROR: %s" % exc, file=sys.stderr)
        return 2

    parser.print_usage(sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
