#!/usr/bin/env python3
"""Option C - local-only HTTP inspector for the agent gateway.

Read-only window onto gateway.py: the active policy, the audit ledger, the
hash-chain verdict, and a sandboxed allow/deny simulation that never appends.

Binding rule: 127.0.0.1 only, and the Host header must name loopback, so a
DNS-rebinding page in a browser cannot reach this inspector.

Reference, not a service: standard library only (http.server, json, html).
No outbound requests are made, no browser is opened, nothing is written.
"""

from __future__ import annotations

import argparse
import html
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gateway  # noqa: E402  (same-directory sibling module)

SUITE_DIR = Path(__file__).resolve().parent
DEFAULT_PORT = 8765
LOOPBACK = "127.0.0.1"


# --------------------------------------------------------------------------
# state
# --------------------------------------------------------------------------

class Inspector:
    """Policy cache (reloaded on mtime change) plus read-only ledger access."""

    def __init__(self, policy_path, audit_path, limit=50):
        self.policy_path = Path(policy_path).expanduser().resolve()
        self.audit_path = Path(audit_path).expanduser().resolve()
        self.limit = limit
        self._lock = threading.Lock()
        self._policy = None
        self._policy_mtime = None
        self._policy_error = None

    def policy(self):
        """Load the policy, reloading when policy.json changes under us."""
        with self._lock:
            try:
                mtime = self.policy_path.stat().st_mtime_ns
            except OSError:
                mtime = None
            if self._policy is None or mtime != self._policy_mtime:
                try:
                    self._policy = gateway.Policy.load(self.policy_path)
                    self._policy_error = None
                except gateway.PolicyError as exc:
                    self._policy = None
                    self._policy_error = str(exc)
                self._policy_mtime = mtime
            return self._policy

    def policy_error(self):
        return self._policy_error

    def chain(self):
        return gateway.verify_chain(self.audit_path)

    def entries(self, limit=None, decision=None, run=None):
        limit = self.limit if limit is None else limit
        rows = []
        if not self.audit_path.exists():
            return rows
        with self.audit_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(entry, dict):
                    continue
                if decision and entry.get("decision") != decision:
                    continue
                if run and entry.get("run_id") != run:
                    continue
                rows.append(entry)
        if limit:
            rows = rows[-limit:]
        return rows


# --------------------------------------------------------------------------
# rendering helpers
# --------------------------------------------------------------------------

class Raw(str):
    """A cell value that is already safe HTML."""


def cell(value):
    if isinstance(value, Raw):
        return str(value)
    return html.escape("" if value is None else str(value))


CSS = """
:root{--bg:#0d1117;--fg:#e6edf3;--dim:#8b949e;--line:#30363d;--card:#161b22;
      --allow:#3fb950;--deny:#f85149;--warn:#d29922;--accent:#388bfd;}
*{box-sizing:border-box}
body{margin:0;padding:24px 28px 56px;background:var(--bg);color:var(--fg);
     font:13px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
h1{font-size:17px;margin:0 0 2px;font-weight:600}
h2{font-size:12px;margin:30px 0 10px;text-transform:uppercase;letter-spacing:.1em;color:var(--dim)}
a{color:var(--accent);text-decoration:none} a:hover{text-decoration:underline}
.sub{color:var(--dim);margin:0 0 18px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:12px 14px}
.card .k{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.08em}
.card .v{font-size:15px;margin-top:4px;word-break:break-all}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line)}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.08em;font-weight:600}
tr:last-child td{border-bottom:none}
.badge{padding:1px 8px;border-radius:10px;font-size:11px;font-weight:700}
.allow{color:var(--allow);border:1px solid var(--allow)}
.deny{color:var(--deny);border:1px solid var(--deny)}
.ok{color:var(--allow)} .bad{color:var(--deny)} .dim{color:var(--dim)} .warn{color:var(--warn)}
form{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:14px;margin:0}
label{display:block;color:var(--dim);font-size:11px;text-transform:uppercase;
      letter-spacing:.08em;margin-bottom:3px}
input,select{width:100%;background:#0b0f14;color:var(--fg);border:1px solid var(--line);
             border-radius:4px;padding:6px 8px;font:inherit}
.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
button{background:var(--accent);color:#fff;border:0;border-radius:4px;padding:8px 16px;
       font:inherit;font-weight:600;cursor:pointer}
pre{background:#0b0f14;border:1px solid var(--line);border-radius:6px;padding:12px;
    overflow:auto;max-height:340px;margin:0}
code{color:var(--warn)}
.note{color:var(--dim);margin:8px 0 0}
footer{margin-top:36px;color:var(--dim);font-size:11px}
"""


def table(headers, rows, empty="no rows"):
    if not rows:
        return '<p class="dim">%s</p>' % html.escape(empty)
    head = "".join("<th>%s</th>" % html.escape(str(h)) for h in headers)
    body = "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % cell(c) for c in row) for row in rows)
    return "<table><thead><tr>%s</tr></thead><tbody>%s</tbody></table>" % (head, body)


def decision_badge(decision):
    kind = "allow" if decision == gateway.ALLOW else "deny"
    return Raw('<span class="badge %s">%s</span>' % (kind, html.escape(str(decision))))


def chain_banner(report):
    bad = report.get("first_bad") or {}
    if not report["ok"] and bad.get("reason") == "missing_file":
        return ('<div class="card"><div class="k">Hash-chain verification</div>'
                '<div class="v dim">empty - no decisions recorded yet</div>'
                '<div class="note">the ledger is created on the first evaluated call</div></div>')
    if report["ok"]:
        return ('<div class="card"><div class="k">Hash-chain verification</div>'
                '<div class="v ok">OK - %d records intact</div>'
                '<div class="note">tip %s...</div></div>'
                % (report["entries"], html.escape(report["tip"][:24])))
    bad = report.get("first_bad") or {}
    return ('<div class="card"><div class="k">Hash-chain verification</div>'
            '<div class="v bad">FAIL - %d records walked</div>'
            '<div class="note">line %s seq %s: %s</div></div>'
            % (report["entries"], html.escape(str(bad.get("line"))),
               html.escape(str(bad.get("seq"))), html.escape(report["message"][:120])))


def page(title, body):
    return ("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            "<title>%s</title><style>%s</style></head><body>%s</body></html>\n"
            % (html.escape(title), CSS, body))


# --------------------------------------------------------------------------
# views
# --------------------------------------------------------------------------

def render_policy_sections(policy):
    s = policy.summary()
    callers = [
        (Raw("<code>%s</code>" % html.escape(name)),
         cell(s["callers"][name]["role"]),
         Raw('<span class="%s">%s</span>'
             % ("ok" if s["callers"][name]["enabled"] else "bad",
                "enabled" if s["callers"][name]["enabled"] else "disabled")),
         cell(", ".join(s["callers"][name]["tools"]) or "-"))
        for name in sorted(s["callers"])
    ]
    tools = [
        (Raw("<code>%s</code>" % html.escape(name)),
         cell(s["tools"][name]["risk"]),
         Raw('<span class="%s">%s</span>'
             % ("warn" if s["tools"][name]["hitl_required"] else "dim",
                "required" if s["tools"][name]["hitl_required"] else "no")),
         cell(", ".join(s["tools"][name]["egress_targets"]) or "none (local-only)"))
        for name in sorted(s["tools"])
    ]
    hosts = [
        (Raw("<code>%s</code>" % html.escape(host)),
         cell(", ".join(str(p) for p in (rule.get("ports") or []))),
         cell(", ".join(rule.get("schemes") or [])))
        for host, rule in sorted(s["egress"]["hosts"].items())
    ]
    roles = [(cell(name), cell((rule or {}).get("description", "")),
              cell(", ".join((rule or {}).get("tools") or [])))
             for name, rule in sorted(s["roles"].items())]
    denied = ", ".join(s["egress"]["denied_hosts"]) or "-"
    return (
        "<h2>Policy - callers (default-deny)</h2>"
        + table(["caller", "role", "state", "granted tools"], callers)
        + "<h2>Policy - roles</h2>"
        + table(["role", "description", "granted tools"], roles)
        + "<h2>Policy - tools</h2>"
        + table(["tool", "risk", "HITL", "egress target"], tools)
        + "<h2>Policy - egress allowlist (default-deny)</h2>"
        + table(["host", "ports", "schemes"], hosts)
        + '<p class="note">explicitly denied hosts: <code>%s</code>'
          ' &middot; global ports: <code>%s</code>'
          ' &middot; global schemes: <code>%s</code></p>'
          % (html.escape(denied),
             html.escape(", ".join(str(p) for p in s["egress"]["global_allowed_ports"])),
             html.escape(", ".join(s["egress"]["global_allowed_schemes"])))
    )


def render_simulate_form(policy):
    s = policy.summary()
    callers = "".join('<option value="%s">' % html.escape(n) for n in sorted(s["callers"]))
    tools = "".join('<option value="%s">' % html.escape(n) for n in sorted(s["tools"]))
    hosts = "".join('<option value="%s">' % html.escape(n) for n in sorted(s["egress"]["hosts"]))
    schemes = "".join('<option value="%s">' % html.escape(n)
                      for n in s["egress"]["global_allowed_schemes"] or ["https"])
    return (
        '<form method="get" action="/simulate">'
        '<div class="row">'
        '<div><label>caller</label><input name="caller" value="agent-planner" list="callerlist">'
        '<datalist id="callerlist">%s</datalist></div>'
        '<div><label>tool</label><input name="tool" value="kb.search" list="toollist">'
        '<datalist id="toollist">%s</datalist></div>'
        '<div><label>egress host</label><input name="host" value="kb.example.internal" list="hostlist">'
        '<datalist id="hostlist">%s</datalist></div>'
        '<div><label>port</label><input name="port" value="443" inputmode="numeric"></div>'
        '<div><label>scheme</label><select name="scheme">%s</select></div>'
        '</div>'
        '<div class="row" style="margin-top:10px;align-items:end">'
        '<div><label>HITL approval</label>'
        '<label style="text-transform:none;letter-spacing:0;color:var(--fg)">'
        '<input type="checkbox" name="hitl" value="on" style="width:auto"> approved by operator</label></div>'
        '<div><button type="submit">simulate policy decision</button></div>'
        '</div>'
        '<p class="note">Free text is allowed in every field - type a caller, tool or host that is '
        'not in the policy to watch default-deny fire. Simulations never append to the audit ledger.</p>'
        '</form>' % (callers, tools, hosts, schemes)
    )


def render_decision(record):
    reasons = record["reasons"] or ["none"]
    return (
        '<h2>Simulation result (nothing written to audit.jsonl)</h2>'
        '<div class="grid">'
        '<div class="card"><div class="k">decision</div><div class="v">%s</div></div>'
        '<div class="card"><div class="k">reasons</div><div class="v">%s</div></div>'
        '<div class="card"><div class="k">caller / role</div><div class="v">%s / %s</div></div>'
        '<div class="card"><div class="k">tool / risk</div><div class="v">%s / %s</div></div>'
        '<div class="card"><div class="k">egress</div><div class="v">%s</div></div>'
        '<div class="card"><div class="k">HITL</div><div class="v">required=%s approved=%s</div></div>'
        '</div><h2>Resulting audit record (would be appended)</h2>'
        '<pre>%s</pre>'
        % (decision_badge(record["decision"]),
           cell(", ".join(reasons)),
           cell(record["caller"]), cell(record["role"]),
           cell(record["tool"]), cell(record["tool_risk"]),
           cell(gateway.fmt_egress(record.get("egress"))),
           cell(record["hitl"]["required"]), cell(record["hitl"]["approved"]),
           html.escape(json.dumps(record, indent=2, sort_keys=True)))
    )


def render_entries(entries, limit, decision_filter, run_filter):
    rows = []
    for entry in reversed(entries):
        run_id = entry.get("run_id")
        rows.append((
            cell(entry.get("seq")),
            cell(entry.get("ts")),
            cell(run_id),
            cell(entry.get("caller")),
            cell(entry.get("tool")),
            cell(gateway.fmt_egress(entry.get("egress"))),
            decision_badge(entry.get("decision")),
            cell(", ".join(entry.get("reasons") or []) or "-"),
            Raw('<code title="%s">%s...</code>'
                % (html.escape(str(entry.get("entry_hash"))), html.escape(str(entry.get("entry_hash"))[:10]))),
        ))
    links = ['<a href="/">all</a>',
             '<a href="/?decision=ALLOW">allow only</a>',
             '<a href="/?decision=DENY">deny only</a>']
    if run_filter:
        links.append('<a href="/">clear run filter</a>')
    return (
        "<h2>Audit ledger (newest first, limit %d)</h2>"
        '<p class="note">%s</p>' % (limit, " &middot; ".join(links))
        + table(["seq", "timestamp", "run", "caller", "tool", "egress", "decision",
                 "reasons", "entry_hash"], rows, empty="no audit records yet")
    )


def render_index(inspector, params):
    policy = inspector.policy()
    if policy is None:
        return page("Option C gateway - policy error",
                    '<h1>Option C - agent gateway inspector</h1>'
                    '<div class="card"><div class="k">policy error</div>'
                    '<div class="v bad">%s</div></div>'
                    % html.escape(inspector.policy_error() or "unknown"))
    s = policy.summary()
    report = inspector.chain()
    decision_filter = (params.get("decision") or [None])[0]
    run_filter = (params.get("run") or [None])[0]
    try:
        limit = int((params.get("limit") or [inspector.limit])[0])
    except (TypeError, ValueError):
        limit = inspector.limit
    limit = max(1, min(limit, 1000))
    entries = inspector.entries(limit=limit, decision=decision_filter, run=run_filter)

    body = [
        "<h1>Option C - agent gateway inspector</h1>",
        '<p class="sub">%s v%s &middot; loopback only &middot; policy sha256 %s...</p>'
        % (html.escape(s["name"]), html.escape(s["version"]), html.escape(s["digest"][:16])),
        '<div class="grid">',
        '<div class="card"><div class="k">default decision</div>'
        '<div class="v bad">%s</div></div>' % html.escape(s["default_decision"].upper()),
        '<div class="card"><div class="k">max calls per run</div>'
        '<div class="v">%s</div></div>' % html.escape(str(s["max_calls_per_run"])),
        '<div class="card"><div class="k">audit ledger</div><div class="v">%s</div>'
        '<div class="note">%d record(s) shown</div></div>'
        % (html.escape(inspector.audit_path.name), len(entries)),
        chain_banner(report),
        "</div>",
        "<h2>Simulate a call (interactive allow/deny check)</h2>",
        render_simulate_form(policy),
    ]
    if params.get("caller") or params.get("tool"):
        call = call_from_params(params)
        record = gateway.evaluate(policy, call, ledger=None, run_id="simulation", commit=False)
        body.append(render_decision(record))
    body.append(render_policy_sections(policy))
    body.append(render_entries(entries, limit, decision_filter, run_filter))
    body.append('<footer>Option C gateway inspector &middot; bound to <code>127.0.0.1</code>'
                ' &middot; audit <code>%s</code> &middot; no writes, no outbound calls</footer>'
                % html.escape(str(inspector.audit_path)))
    return page("Option C - agent gateway inspector", "".join(body))


def call_from_params(params):
    def first(name, default=""):
        values = params.get(name) or [default]
        return (values[0] or "").strip()

    caller = first("caller", "agent-planner")
    tool = first("tool", "kb.search")
    host = first("host")
    port_raw = first("port")
    scheme = first("scheme") or "https"
    call = {"caller": caller, "tool": tool}
    if host or port_raw:
        port = int(port_raw) if port_raw.isdigit() else port_raw
        call["egress"] = {"host": host, "port": port, "scheme": scheme}
    if first("hitl").lower() in ("on", "true", "1", "yes", "approved"):
        call["hitl"] = {"approved": True, "approver": "local-operator"}
    return call


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "OptionCGateway/1.0"
    protocol_version = "HTTP/1.1"
    inspector = None  # set by serve()

    # -- plumbing ---------------------------------------------------------

    def log_message(self, fmt, *args):
        sys.stderr.write("[gui] %s - %s\n" % (self.address_string(), fmt % args))

    def _host_ok(self):
        host = (self.headers.get("Host") or "").strip().lower()
        name = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        return name in (LOOPBACK, "localhost", "[::1]")

    def _send(self, status, body, ctype="text/html; charset=utf-8"):
        payload = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _json(self, status, obj):
        self._send(status, json.dumps(obj, indent=2, sort_keys=True),
                   "application/json; charset=utf-8")

    def _params(self, parsed, body=b""):
        params = parse_qs(parsed.query)
        if body:
            text = body.decode("utf-8", "replace")
            if text.strip().startswith("{"):
                try:
                    data = json.loads(text)
                    if isinstance(data, dict):
                        for key, value in data.items():
                            params[key] = [json.dumps(value) if isinstance(value, (dict, list)) else str(value)]
                except json.JSONDecodeError:
                    pass
            else:
                for key, values in parse_qs(text).items():
                    params.setdefault(key, values)
        return params

    # -- routes -----------------------------------------------------------

    def do_GET(self):
        self._dispatch("GET")

    def do_HEAD(self):
        self._dispatch("HEAD")

    def do_POST(self):
        self._dispatch("POST")

    def _dispatch(self, method):
        if not self._host_ok():
            self._send(400, page("rejected", '<h1>400 - non-loopback Host header</h1>'))
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        body = b""
        if method == "POST":
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            body = self.rfile.read(length) if length > 0 else b""
        params = self._params(parsed, body)
        inspector = self.inspector

        try:
            if path in ("/", "/index.html"):
                self._send(200, render_index(inspector, params))
            elif path == "/simulate":
                policy = inspector.policy()
                if policy is None:
                    self._send(200, render_index(inspector, params))
                    return
                call = call_from_params(params)
                record = gateway.evaluate(policy, call, ledger=None, run_id="simulation", commit=False)
                if method == "POST" and "application/json" in (self.headers.get("Content-Type") or ""):
                    self._json(200, {"call": call, "record": record, "audit_appended": False})
                    return
                body_html = [
                    "<h1>Option C - simulation</h1>",
                    '<p class="sub"><a href="/">&larr; back to the inspector</a></p>',
                    render_decision(record),
                    render_simulate_form(policy),
                ]
                self._send(200, page("Option C - simulation", "".join(body_html)))
            elif path == "/healthz":
                self._json(200, {"ok": True, "bind": LOOPBACK, "policy": str(inspector.policy_path),
                                 "audit": str(inspector.audit_path)})
            elif path == "/api/policy":
                policy = inspector.policy()
                if policy is None:
                    self._json(500, {"ok": False, "error": inspector.policy_error()})
                else:
                    self._json(200, {"ok": True, "summary": policy.summary()})
            elif path == "/api/verify":
                self._json(200, inspector.chain())
            elif path == "/api/audit":
                decision = (params.get("decision") or [None])[0]
                run = (params.get("run") or [None])[0]
                try:
                    limit = int((params.get("limit") or [inspector.limit])[0])
                except (TypeError, ValueError):
                    limit = inspector.limit
                self._json(200, {
                    "ok": True,
                    "audit": str(inspector.audit_path),
                    "chain": inspector.chain(),
                    "entries": inspector.entries(limit=max(1, min(limit, 1000)),
                                                 decision=decision, run=run),
                })
            elif path == "/api/simulate":
                policy = inspector.policy()
                if policy is None:
                    self._json(500, {"ok": False, "error": inspector.policy_error()})
                    return
                if method == "POST" and body.strip().startswith(b"{"):
                    call = json.loads(body.decode("utf-8"))
                    if not isinstance(call, dict):
                        raise ValueError("call must be a JSON object")
                else:
                    call = call_from_params(params)
                record = gateway.evaluate(policy, call, ledger=None, run_id="simulation", commit=False)
                self._json(200, {"ok": True, "call": call, "record": record, "audit_appended": False})
            elif path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
            else:
                self._send(404, page("not found", '<h1>404 - not found</h1><p><a href="/">home</a></p>'))
        except (ValueError, gateway.PolicyError) as exc:
            self._send(400, page("bad request", '<h1>400 - %s</h1>' % html.escape(str(exc))))
        except BrokenPipeError:
            pass


def serve(args) -> int:
    policy_path = Path(args.policy).expanduser().resolve()
    audit_path = Path(args.audit).expanduser().resolve()
    try:
        gateway.Policy.load(policy_path)  # fail fast with a readable message
    except gateway.PolicyError as exc:
        print("POLICY ERROR: %s" % exc, file=sys.stderr)
        return 2
    if args.host not in (LOOPBACK, "localhost"):
        print("refusing to bind %r: this inspector is loopback only (127.0.0.1)" % args.host,
              file=sys.stderr)
        return 2
    port = args.port
    if port is None:
        raw = os.environ.get("GATEWAY_GUI_PORT", "").strip()
        port = int(raw) if raw.isdigit() else DEFAULT_PORT
    if not 0 <= port <= 65535:
        print("port out of range: %r" % port, file=sys.stderr)
        return 2

    Handler.inspector = Inspector(policy_path, audit_path, limit=args.limit)
    httpd = ThreadingHTTPServer((LOOPBACK, port), Handler)
    httpd.daemon_threads = True
    bound_host, bound_port = httpd.server_address[0], httpd.server_address[1]
    print("serving on http://%s:%d" % (bound_host, bound_port), flush=True)
    print("  policy: %s" % policy_path, flush=True)
    print("  audit:  %s" % audit_path, flush=True)
    print("  stop with Ctrl-C (no browser is opened)", flush=True)
    try:
        httpd.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\nstopped", flush=True)
    finally:
        httpd.server_close()
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="gui_server.py",
        description="Local-only (127.0.0.1) inspector for the Option C agent gateway.")
    parser.add_argument("--policy", default=str(SUITE_DIR / "policy.json"))
    parser.add_argument("--audit", default=str(SUITE_DIR / "audit.jsonl"))
    parser.add_argument("--port", type=int, default=None,
                        help="default 8765, or $GATEWAY_GUI_PORT")
    parser.add_argument("--host", default=LOOPBACK,
                        help="127.0.0.1 or localhost; anything else is refused")
    parser.add_argument("--limit", type=int, default=50, help="audit rows shown by default")
    return serve(parser.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
