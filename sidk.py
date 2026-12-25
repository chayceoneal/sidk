#!/usr/bin/env python3
"""Sidk: a plain-English inventory of the AI tools on this Mac.

Lists which AI tools are installed, what each one can do, and why people
typically have it. Read-only: nothing is changed and nothing leaves this Mac.
Secrets are never printed; only their presence or names are reported.

Usage:
    python3 sidk.py            # writes an HTML + JSON report, opens the HTML
    python3 sidk.py --no-open  # don't open the report afterwards
    python3 sidk.py --out DIR  # choose where the report is saved
"""
import argparse
import datetime
import glob
import html
import json
import os
import platform
import plistlib
import re
import shutil
import sqlite3
import subprocess
import sys

HOME = os.path.expanduser("~")
HERE = os.path.dirname(os.path.abspath(__file__))
CLAUDE_SUPPORT = os.path.join(HOME, "Library", "Application Support", "Claude")


# ---------------------------------------------------------------- helpers

def tilde(text):
    """Show paths as ~/... so the report doesn't expose the account name."""
    return str(text).replace(HOME, "~")


def expand(path):
    return path.replace("~", HOME, 1) if path.startswith("~") else path


def read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def run(cmd, timeout=20):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return out.stdout
    except Exception:
        return ""


def esc(text):
    return html.escape(tilde(text), quote=True)


# ---------------------------------------------------------------- scanning

def installed_apps():
    """Map app file name -> {path, bundle_id, version} for /Applications and ~/Applications."""
    found = {}
    for base in ("/Applications", os.path.join(HOME, "Applications")):
        try:
            names = os.listdir(base)
        except OSError:
            continue
        for name in names:
            if not name.endswith(".app"):
                continue
            path = os.path.join(base, name)
            info = {}
            try:
                with open(os.path.join(path, "Contents", "Info.plist"), "rb") as fh:
                    info = plistlib.load(fh)
            except Exception:
                pass
            found[name] = {
                "path": path,
                "bundle_id": info.get("CFBundleIdentifier"),
                "version": info.get("CFBundleShortVersionString"),
            }
    return found


def running_processes():
    procs = []
    for line in run(["ps", "-axo", "pid=,comm="]).splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            procs.append((int(parts[0]), parts[1]))
    return procs


def editor_extensions():
    names = []
    for folder in ("~/.vscode/extensions", "~/.cursor/extensions"):
        try:
            names += [n.lower() for n in os.listdir(expand(folder))]
        except OSError:
            pass
    return names


def detect_tools(catalog, apps, procs, extensions):
    results = []
    for tool in catalog["tools"]:
        match = tool["match"]
        evidence, bundle_ids, version = [], [], None
        has_program = False

        for app_name in match.get("apps", []):
            if app_name in apps:
                app = apps[app_name]
                has_program = True
                evidence.append("App found at " + app["path"])
                version = version or app.get("version")
                if app.get("bundle_id"):
                    bundle_ids.append(app["bundle_id"])
        for binary in match.get("bins", []):
            location = shutil.which(binary)
            if location:
                has_program = True
                evidence.append("Command found at " + location)
        for prefix in match.get("extensions", []):
            hits = [n for n in extensions if n.startswith(prefix)]
            if hits:
                has_program = True
                evidence.append("Editor extension found: " + hits[0])
        traces = False
        for folder in match.get("dirs", []):
            if os.path.isdir(expand(folder)):
                traces = True
                evidence.append("Settings folder found at " + folder)

        pids = []
        for needle in match.get("process_contains", []):
            pids += [pid for pid, comm in procs if needle in comm]
        pids = sorted(set(pids))
        if pids:
            evidence.append("Currently running (%d process%s)" % (len(pids), "" if len(pids) == 1 else "es"))

        if not (has_program or traces or pids):
            continue
        if pids:
            status = "running"
        elif has_program:
            status = "installed"
        else:
            status = "traces"
        results.append({
            "id": tool["id"], "name": tool["name"], "vendor": tool["vendor"], "kind": tool["kind"],
            "what": tool["what"], "why": tool["why"], "control": tool["control"], "manage": tool["manage"],
            "can": [dict(c) for c in tool["can"]],
            "status": status, "version": version, "evidence": evidence,
            "bundle_ids": bundle_ids, "pids": pids, "detected": [],
        })
    return results


def safe_command(server):
    """Describe a local MCP server without ever printing arguments that could hold secrets."""
    command = os.path.basename(str(server.get("command", "")))
    args = [a for a in server.get("args", []) if isinstance(a, str)]
    first = next((a for a in args if not a.startswith("-")), "")
    if "=" in first or len(first) > 80:
        first = ""
    return (command + " " + first).strip()


def add_servers(entries, servers, source, plugin=None):
    if not isinstance(servers, dict):
        return
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        if cfg.get("url"):
            kind, target = "hosted", re.sub(r"^https?://", "", cfg["url"]).split("/")[0]
        elif cfg.get("command"):
            kind, target = "local", safe_command(cfg)
        else:
            kind, target = "hosted", ""
        entries.append({"name": name, "source": source, "plugin": plugin, "kind": kind, "target": target})


def toml_server_names(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return re.findall(r"^\[mcp_servers\.([^\].]+)\]", fh.read(), re.M)
    except Exception:
        return []


def find_connectors(catalog, project_paths):
    entries = []
    needs_auth = read_json(os.path.join(HOME, ".claude", "mcp-needs-auth-cache.json")) or {}

    pattern = os.path.join(CLAUDE_SUPPORT, "local-agent-mode-sessions", "**", "rpm", "plugin_*", ".mcp.json")
    for path in glob.glob(pattern, recursive=True):
        plugin_dir = os.path.dirname(path)
        manifest = read_json(os.path.join(plugin_dir, ".claude-plugin", "plugin.json")) or {}
        plugin = manifest.get("name", os.path.basename(plugin_dir))
        data = read_json(path) or {}
        servers = data.get("mcpServers") if isinstance(data.get("mcpServers"), dict) else data
        before = len(entries)
        add_servers(entries, servers, "Claude plugin '%s'" % plugin, plugin)
        for e in entries[before:]:
            e["needs_signin"] = ("plugin:%s:%s" % (plugin, e["name"])) in needs_auth

    claude_json = read_json(os.path.join(HOME, ".claude.json")) or {}
    add_servers(entries, claude_json.get("mcpServers"), "Claude Code settings")
    for proj, cfg in (claude_json.get("projects") or {}).items():
        if isinstance(cfg, dict):
            add_servers(entries, cfg.get("mcpServers"), "Claude Code project " + proj)

    candidates = [os.path.join(os.getcwd(), ".mcp.json")] + [os.path.join(p, ".mcp.json") for p in project_paths]
    for path in dict.fromkeys(candidates):
        data = read_json(path)
        if isinstance(data, dict):
            add_servers(entries, data.get("mcpServers"), "Project file " + path)

    for path, label in (
        (os.path.join(CLAUDE_SUPPORT, "claude_desktop_config.json"), "Claude desktop settings"),
        (os.path.join(HOME, ".cursor", "mcp.json"), "Cursor settings"),
        (os.path.join(HOME, ".codeium", "windsurf", "mcp_config.json"), "Windsurf settings"),
        (os.path.join(HOME, ".gemini", "settings.json"), "Gemini CLI settings"),
    ):
        data = read_json(path)
        if isinstance(data, dict):
            add_servers(entries, data.get("mcpServers"), label)
    for name in toml_server_names(os.path.join(HOME, ".codex", "config.toml")):
        entries.append({"name": name, "source": "Codex settings", "plugin": None, "kind": "local", "target": ""})

    merged = {}
    for e in entries:
        key = re.sub(r"[^a-z0-9]", "", e["name"].lower())
        item = merged.setdefault(key, {"raw": e["name"], "sources": [], "kinds": set(), "targets": set(), "signin": []})
        if e["source"] not in item["sources"]:
            item["sources"].append(e["source"])
        item["kinds"].add(e["kind"])
        if e["target"]:
            item["targets"].add(e["target"])
        if "needs_signin" in e:
            item["signin"].append(e["needs_signin"])

    connectors = []
    for key, item in sorted(merged.items()):
        known = None
        for cat_key, cat in catalog["connectors"].items():
            if cat_key in key:
                known = cat
                break
        if item["signin"] and all(item["signin"]):
            status = "Waiting for you to sign in"
        elif any(item["signin"]):
            status = "Waiting for sign-in in at least one place"
        elif "local" in item["kinds"]:
            status = "Runs a small program on this Mac"
        else:
            status = "Set up (sign-in status isn't visible to this report)"
        connectors.append({
            "name": known["name"] if known else item["raw"],
            "what": known["what"] if known else "No plain-English description on file for this connector yet.",
            "why": known["why"] if known else "Check with whoever set it up, or look at its documentation.",
            "described": bool(known),
            "status": status,
            "needs_signin": any(item["signin"]),
            "sources": item["sources"],
            "targets": sorted(item["targets"]),
        })
    return connectors


def claude_settings():
    out = {"rules": [], "desktop": [], "folders": []}
    files = [os.path.join(HOME, ".claude", "settings.json"), os.path.join(HOME, ".claude", "settings.local.json"),
             os.path.join(os.getcwd(), ".claude", "settings.json"), os.path.join(os.getcwd(), ".claude", "settings.local.json")]
    found_any = False
    for path in files:
        data = read_json(path)
        if not isinstance(data, dict):
            continue
        found_any = True
        perms = data.get("permissions") or {}
        hooks = data.get("hooks") or {}
        out["rules"].append({
            "file": path,
            "mode": perms.get("defaultMode") or "default",
            "allow": len(perms.get("allow") or []),
            "deny": len(perms.get("deny") or []),
            "ask": len(perms.get("ask") or []),
            "hooks": sum(len(v) if isinstance(v, list) else 1 for v in hooks.values()) if isinstance(hooks, dict) else 0,
        })
    out["has_rules"] = found_any

    desktop = read_json(os.path.join(CLAUDE_SUPPORT, "claude_desktop_config.json")) or {}
    prefs = desktop.get("preferences") or {}
    labels = {
        "coworkBrowserToolsEnabled": "Browser tools (lets Claude use a web browser)",
        "coworkWebSearchEnabled": "Web search",
        "coworkScheduledTasksEnabled": "Scheduled tasks in Cowork (run on a timer)",
        "ccdScheduledTasksEnabled": "Scheduled tasks in Code (run on a timer)",
    }
    for key, label in labels.items():
        if key in prefs:
            out["desktop"].append({"label": label, "on": bool(prefs[key])})
    if prefs.get("coworkPreferredBrowser"):
        out["preferred_browser"] = str(prefs["coworkPreferredBrowser"]).title()
    if desktop.get("coworkUserFilesPath"):
        out["folders"].append({"path": desktop["coworkUserFilesPath"], "why": "Shared folder for Claude's Cowork mode"})
    return out


def claude_project_folders():
    data = read_json(os.path.join(HOME, ".claude.json")) or {}
    paths = [p for p in (data.get("projects") or {}) if os.path.isdir(p) and "scratch-workspaces" not in p]
    return sorted(paths)


def privacy_grants(catalog, tools):
    """Read macOS privacy grants for AI tools. Needs Full Disk Access to be readable."""
    wanted = {}
    for t in tools:
        for bid in t["bundle_ids"]:
            wanted[bid] = t["name"]
    readable, rows = False, []
    for db_path in (os.path.join(HOME, "Library", "Application Support", "com.apple.TCC", "TCC.db"),
                    "/Library/Application Support/com.apple.TCC/TCC.db"):
        try:
            con = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True, timeout=2)
            cur = con.execute("SELECT service, client FROM access WHERE auth_value IN (2,3)")
            data = cur.fetchall()
            con.close()
        except Exception:
            continue
        readable = True
        for service, client in data:
            service = service.replace("kTCCService", "")
            for bid, tool_name in wanted.items():
                if client == bid or client.startswith(bid + "."):
                    meta = catalog["privacy_services"].get(service, {"label": service, "plain": "A macOS permission not described here.", "cap": None, "risk": "low"})
                    rows.append({"tool": tool_name, "label": meta["label"], "plain": meta["plain"], "cap": meta.get("cap"), "risk": meta.get("risk", "low")})
    seen, unique = set(), []
    for r in rows:
        k = (r["tool"], r["label"])
        if k not in seen:
            seen.add(k)
            unique.append(r)
    risk_order = {"high": 0, "medium": 1, "low": 2}
    unique.sort(key=lambda r: (risk_order.get(r["risk"], 2), r["tool"], r["label"]))
    return {"readable": readable, "rows": unique}


def background_items(catalog):
    keywords = catalog["background_keywords"]
    matched, total = [], 0
    for folder in (os.path.join(HOME, "Library", "LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons"):
        for path in glob.glob(os.path.join(folder, "*.plist")):
            total += 1
            label = os.path.basename(path)
            try:
                with open(path, "rb") as fh:
                    label = plistlib.load(fh).get("Label", label)
            except Exception:
                pass
            if any(k in (label + os.path.basename(path)).lower() for k in keywords):
                matched.append({"label": label, "path": path})

    cron = run(["crontab", "-l"])
    if cron and "no crontab" not in cron.lower():
        for line in cron.splitlines():
            line = line.strip()
            if line and not line.startswith("#") and any(k in line.lower() for k in keywords):
                total += 1
                matched.append({"label": "Scheduled job (cron)", "path": line})
    return {"matched": matched, "total": total}


def listening_servers(tools):
    pid_to_tool = {pid: t["name"] for t in tools for pid in t["pids"]}
    rows = []
    if not pid_to_tool:
        return rows
    for line in run(["lsof", "-iTCP", "-sTCP:LISTEN", "-nP"]).splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9 or not parts[1].isdigit() or int(parts[1]) not in pid_to_tool:
            continue
        address = parts[8]
        local_only = address.startswith("127.0.0.1") or address.startswith("[::1]") or address.startswith("localhost")
        rows.append({"tool": pid_to_tool[int(parts[1])], "address": address, "local_only": local_only})
    return rows


def outbound_connections(tools):
    """A one-shot snapshot of established outbound connections from running AI tools.
    Not real-time monitoring, just what lsof sees right now."""
    pid_to_tool = {pid: t["name"] for t in tools for pid in t["pids"]}
    rows, seen = [], set()
    if not pid_to_tool:
        return rows
    for line in run(["lsof", "-iTCP", "-sTCP:ESTABLISHED", "-nP"]).splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9 or not parts[1].isdigit() or int(parts[1]) not in pid_to_tool:
            continue
        address = parts[8]
        if "->" not in address:
            continue
        remote = address.split("->", 1)[1]
        tool = pid_to_tool[int(parts[1])]
        key = (tool, remote)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"tool": tool, "remote": remote})
    return rows


def credential_stores(catalog):
    present = [dict(c) for c in catalog["credential_locations"] if os.path.exists(expand(c["path"]))]
    ssh_keys = [f for f in glob.glob(os.path.join(HOME, ".ssh", "id_*")) if not f.endswith(".pub")]
    agent = run(["ssh-add", "-l"]).strip()
    agent_count = 0 if (not agent or "no identities" in agent.lower() or "could not open" in agent.lower()) else len(agent.splitlines())
    return {"present": present, "ssh_keys": len(ssh_keys), "agent_identities": agent_count}


def environment_names():
    pattern = re.compile(r"key|token|secret|pass|auth|credential|aws|gcp|azure|github|openai|anthropic", re.I)
    return sorted(n for n in os.environ if pattern.search(n))


# ---------------------------------------------------------------- analysis

def add_detected_notes(tools, connectors, settings, grants):
    """Attach evidence-based findings to the tools they belong to."""
    by_id = {t["id"]: t for t in tools}
    claude = [by_id[i] for i in ("claude-desktop", "claude-code") if i in by_id]
    for t in claude:
        t["detected_caps"] = {}
    if "claude-desktop" in by_id:
        d = by_id["claude-desktop"]
        for item in settings["desktop"]:
            d["detected"].append("%s is %s in settings." % (item["label"], "turned on" if item["on"] else "turned off"))
            if item["on"] and "Scheduled" in item["label"]:
                d["detected_caps"]["background"] = "Scheduled tasks are enabled."
            if item["on"] and ("Browser" in item["label"] or "Web search" in item["label"]):
                d["detected_caps"]["web"] = item["label"] + " is on."
        if settings.get("preferred_browser"):
            d["detected"].append("Preferred browser for its browser tools: %s." % settings["preferred_browser"])
    if claude and connectors:
        usable = [c for c in connectors if any("Claude" in s for s in c["sources"])]
        if usable:
            signed_out = sum(1 for c in usable if c["needs_signin"])
            note = "%d connected service%s configured" % (len(usable), "" if len(usable) == 1 else "s")
            if signed_out:
                note += ", %d still waiting for sign-in" % signed_out
            for t in claude:
                t["detected"].append(note + ".")
                t["detected_caps"]["accounts"] = note + "."
    if "claude-code" in by_id:
        c = by_id["claude-code"]
        if settings["has_rules"]:
            for r in settings["rules"]:
                c["detected"].append("Permission settings in %s: mode '%s', %d always-allow, %d always-deny, %d always-ask rules, %d hooks." % (
                    r["file"], r["mode"], r["allow"], r["deny"], r["ask"], r["hooks"]))
        else:
            c["detected"].append("No custom permission rules found, so default behavior applies (it asks before edits and commands).")
    for row in grants["rows"]:
        for t in tools:
            if t["name"] == row["tool"]:
                t["detected"].append("macOS permission granted: %s. %s" % (row["label"], row["plain"]))
                if row.get("cap"):
                    t.setdefault("detected_caps", {})[row["cap"]] = "macOS permission: " + row["label"] + "."


def build_capability_view(catalog, tools):
    view = []
    for cap_id, cap in catalog["capabilities"].items():
        holders = []
        for t in tools:
            typical = next((c for c in t["can"] if c["id"] == cap_id), None)
            seen = (t.get("detected_caps") or {}).get(cap_id)
            if typical or seen:
                holders.append({"tool": t["name"], "note": typical["note"] if typical else "",
                                "seen": seen or ""})
        if holders:
            view.append({"id": cap_id, "label": cap["label"], "plain": cap["plain"], "holders": holders})
    return view


# ---------------------------------------------------------------- HTML

CSS = """
:root{--bg:#f7f6f3;--card:#fff;--ink:#1f2328;--muted:#5d6670;--line:#e3e1db;--accent:#2f5d8a;--chip:#eef3f8;--ok:#2e6b4f;--okbg:#e6f2ec;--info:#44566b;--infobg:#eceff3;--warn:#8a5a1f;--warnbg:#f5e9d8;--bad:#9a3a36;--badbg:#f6e2e0}
@media (prefers-color-scheme:dark){:root{--bg:#16191d;--card:#1e2227;--ink:#e8e9ea;--muted:#a3abb4;--line:#31373e;--accent:#8fb6dd;--chip:#26303b;--ok:#8cc9a9;--okbg:#1f3329;--info:#b4c0cd;--infobg:#2a3038;--warn:#e0b67e;--warnbg:#3a2f1e;--bad:#e2918d;--badbg:#3a2220}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}
main{max-width:860px;margin:0 auto;padding:32px 16px 64px}
h1{font-size:28px;margin:0 0 4px}h2{font-size:21px;margin:40px 0 4px}h3{font-size:17px;margin:0}
.lede{color:var(--muted);margin:0 0 20px}.section-intro{color:var(--muted);margin:0 0 14px}
.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.stat b{display:block;font-size:28px;line-height:1.1}.stat span{color:var(--muted);font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin:0 0 14px}
.head{display:flex;justify-content:space-between;gap:12px;align-items:flex-start;flex-wrap:wrap}
.sub{color:var(--muted);font-size:14px}
.badge{font-size:13px;padding:2px 10px;border-radius:999px;background:var(--infobg);color:var(--info);white-space:nowrap}
.badge.running{background:var(--okbg);color:var(--ok)}
.badge.risk-high{background:var(--badbg);color:var(--bad)}
.badge.risk-medium{background:var(--warnbg);color:var(--warn)}
.badge.risk-low{background:var(--infobg);color:var(--info)}
dl{margin:12px 0 0}dt{font-weight:600;font-size:14px;color:var(--muted);margin-top:10px}dd{margin:2px 0 0}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin:4px 0 0;padding:0;list-style:none}
.chips li{background:var(--chip);color:var(--accent);padding:2px 10px;border-radius:999px;font-size:14px}
ul.plain{margin:4px 0 0;padding-left:20px}
details{margin-top:12px}summary{cursor:pointer;color:var(--accent);font-size:14px}
.small{font-size:13px;color:var(--muted)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
td,th{text-align:left;vertical-align:top;padding:10px 14px;border-bottom:1px solid var(--line);font-size:15px}
tr:last-child td{border-bottom:0}th{font-size:13px;color:var(--muted);background:var(--bg)}
.note{background:var(--infobg);border-radius:10px;padding:12px 16px;color:var(--info);margin:14px 0}
footer{margin-top:48px;color:var(--muted);font-size:14px}
@media print{body{background:#fff}details{display:block}.card,.stat,table{break-inside:avoid}}
"""

STATUS_TEXT = {"running": "Running now", "installed": "Installed", "traces": "Settings found"}


def render_tool(t):
    caps = []
    for c in t["can"]:
        caps.append(c["id"])
    chips = "".join("<li>%s</li>" % esc(CAT["capabilities"][c]["label"]) for c in caps if c in CAT["capabilities"])
    extra_caps = [c for c in (t.get("detected_caps") or {}) if c not in caps and c in CAT["capabilities"]]
    chips += "".join("<li>%s</li>" % esc(CAT["capabilities"][c]["label"]) for c in extra_caps)
    notes = "".join("<li>%s</li>" % esc(c["note"]) for c in t["can"] if c["note"])
    seen = "".join("<li>%s</li>" % esc(d) for d in t["detected"])
    version = (" · version %s" % esc(t["version"])) if t.get("version") else ""
    return (
        '<article class="card"><div class="head"><div><h3>%s</h3><div class="sub">%s · %s%s</div></div>'
        '<span class="badge %s">%s</span></div><dl>'
        '<dt>What it is</dt><dd>%s</dd>'
        '<dt>Why people typically have it</dt><dd>%s</dd>'
        '<dt>What it can do</dt><dd><ul class="chips">%s</ul>%s</dd>'
        '<dt>How you stay in control</dt><dd>%s</dd>'
        '<dt>How to review or remove it</dt><dd>%s</dd>%s</dl>'
        '<details><summary>How this report found it</summary><ul class="plain small">%s</ul></details></article>'
    ) % (
        esc(t["name"]), esc(t["vendor"]), esc(t["kind"]), version,
        "running" if t["status"] == "running" else "", STATUS_TEXT[t["status"]],
        esc(t["what"]), esc(t["why"]), chips,
        ('<ul class="plain small">%s</ul>' % notes) if notes else "",
        esc(t["control"]), esc(t["manage"]),
        ('<dt>Settings seen on this Mac</dt><dd><ul class="plain">%s</ul></dd>' % seen) if seen else "",
        "".join("<li>%s</li>" % esc(e) for e in t["evidence"]),
    )


def render_report(data):
    tools, connectors = data["tools"], data["connectors"]
    parts = ['<!doctype html><html lang="en"><head><meta charset="utf-8">'
             '<meta name="viewport" content="width=device-width,initial-scale=1">'
             '<title>Sidk</title><style>%s</style></head><body><main>' % CSS]
    parts.append("<h1>Sidk</h1>")
    parts.append('<p class="lede">An inventory of the AI tools on this Mac, what each can do, and why people typically have them. '
                 'Scanned %s on %s.</p>' % (esc(data["generated"]), esc(data["system"])))
    parts.append('<div class="note">This is a list, not a warning. Having an item here is normal; the goal is to make it visible. '
                 'The scan only reads. It changed nothing and sent nothing off this Mac.</div>')

    running = sum(1 for t in tools if t["status"] == "running")
    parts.append('<div class="summary">'
                 '<div class="stat"><b>%d</b><span>AI tools found (%d running now)</span></div>'
                 '<div class="stat"><b>%d</b><span>connected services</span></div>'
                 '<div class="stat"><b>%d</b><span>kinds of access in use</span></div>'
                 '<div class="stat"><b>%d</b><span>background items from AI tools</span></div></div>' % (
                     len(tools), running, len(connectors), len(data["capabilities"]), len(data["background"]["matched"])))

    parts.append("<h2>AI tools on this Mac</h2><p class='section-intro'>Each card says what the tool is, why people usually install it, and what it is able to do.</p>")
    parts += [render_tool(t) for t in tools] or ["<p>No known AI tools were found.</p>"]

    parts.append("<h2>What AI tools can do here</h2><p class='section-intro'>The same information grouped by ability. “Typically” comes from how the tool is designed; “Seen” means this report found it on your Mac.</p>")
    rows = []
    for cap in data["capabilities"]:
        who = "".join("<div><b>%s</b>%s%s</div>" % (
            esc(h["tool"]),
            (" — " + esc(h["note"])) if h["note"] else "",
            (" <span class='small'>(Seen: %s)</span>" % esc(h["seen"])) if h["seen"] else "") for h in cap["holders"])
        rows.append("<tr><td><b>%s</b><div class='small'>%s</div></td><td>%s</td></tr>" % (esc(cap["label"]), esc(cap["plain"]), who))
    parts.append("<table><tr><th>Ability</th><th>Tools that have it</th></tr>%s</table>" % "".join(rows))

    parts.append("<h2>Connected services</h2><p class='section-intro'>Connectors let an AI tool reach an outside service you use. A connector only works after you sign in to that service.</p>")
    if connectors:
        for c in connectors:
            target = (" · " + ", ".join(c["targets"])) if c["targets"] else ""
            parts.append('<article class="card"><div class="head"><h3>%s</h3><span class="badge">%s</span></div><dl>'
                         '<dt>What it can do</dt><dd>%s</dd><dt>Why it is usually connected</dt><dd>%s</dd></dl>'
                         '<div class="small">Provided by: %s%s</div></article>' % (
                             esc(c["name"]), esc(c["status"]), esc(c["what"]), esc(c["why"]), esc("; ".join(c["sources"])), esc(target)))
    else:
        parts.append("<p>No connected services were found.</p>")

    settings = data["claude_settings"]
    parts.append("<h2>Claude's settings and folders</h2>")
    if settings["desktop"] or settings["rules"]:
        parts.append("<p class='section-intro'>Settings found that shape what Claude can do on its own. Each chat session also has its own approval mode, shown inside the app.</p><ul class='plain'>")
        for item in settings["desktop"]:
            parts.append("<li>%s: <b>%s</b></li>" % (esc(item["label"]), "on" if item["on"] else "off"))
        for r in settings["rules"]:
            parts.append("<li>Claude Code rules in %s: mode “%s”, %d always-allow, %d always-deny, %d always-ask, %d hooks</li>" % (
                esc(r["file"]), esc(r["mode"]), r["allow"], r["deny"], r["ask"], r["hooks"]))
        if not settings["has_rules"]:
            parts.append("<li>No custom Claude Code permission rules: default behavior applies (asks before edits and commands).</li>")
        parts.append("</ul>")
    folders = settings["folders"] + [{"path": p, "why": "Folder where Claude Code has been used"} for p in data["project_folders"][:25]]
    if folders:
        parts.append("<p class='section-intro'>Folders Claude has been used in or shared. This is history, not a limit: Claude Code works from the folder it is started in.</p><ul class='plain'>")
        parts += ["<li><code>%s</code> <span class='small'>%s</span></li>" % (esc(f["path"]), esc(f["why"])) for f in folders]
        if len(data["project_folders"]) > 25:
            parts.append("<li class='small'>…and %d more</li>" % (len(data["project_folders"]) - 25))
        parts.append("</ul>")
    if not (settings["desktop"] or settings["rules"] or folders):
        parts.append("<p>No Claude settings or folders were found.</p>")

    parts.append("<h2>macOS privacy permissions</h2>")
    grants = data["grants"]
    if not grants["readable"]:
        parts.append("<div class='note'>This part of the report is incomplete. macOS keeps the list of app permissions private unless the app running this report has <b>Full Disk Access</b>. "
                     "To include it: open System Settings &gt; Privacy &amp; Security &gt; Full Disk Access, switch on Terminal, then run the report again. "
                     "You can also check by hand in System Settings &gt; Privacy &amp; Security.</div>")
    elif grants["rows"]:
        parts.append("<p class='section-intro'>Permissions you have granted to AI tools through macOS, riskiest first.</p><table><tr><th>Tool</th><th>Permission</th><th>Risk</th><th>What it allows</th></tr>%s</table>" % "".join(
            "<tr><td>%s</td><td>%s</td><td><span class='badge risk-%s'>%s</span></td><td>%s</td></tr>" % (
                esc(r["tool"]), esc(r["label"]), esc(r["risk"]), esc(r["risk"].capitalize()), esc(r["plain"])) for r in grants["rows"]))
    else:
        parts.append("<p>No macOS privacy permissions have been granted to the AI tools found.</p>")

    bg = data["background"]
    parts.append("<h2>Running in the background</h2>")
    if bg["matched"]:
        parts.append("<p class='section-intro'>Background items registered by AI tools:</p><ul class='plain'>%s</ul>" % "".join(
            "<li>%s <span class='small'>(%s)</span></li>" % (esc(b["label"]), esc(b["path"])) for b in bg["matched"]))
    else:
        parts.append("<p>None of the %d background items registered on this Mac belong to AI tools.</p>" % bg["total"])
    if data["listening"]:
        parts.append("<p class='section-intro'>Local connections opened by running AI tools:</p><ul class='plain'>%s</ul>" % "".join(
            "<li>%s on %s — %s</li>" % (esc(r["tool"]), esc(r["address"]),
                                       "reachable only from this Mac" if r["local_only"] else "reachable from other devices on your network") for r in data["listening"]))
    if data["outbound"]:
        parts.append("<p class='section-intro'>Internet connections open right now from running AI tools (a snapshot, not ongoing monitoring):</p><ul class='plain'>%s</ul>" % "".join(
            "<li>%s &rarr; %s</li>" % (esc(r["tool"]), esc(r["remote"])) for r in data["outbound"]))

    cred = data["credentials"]
    parts.append("<h2>Sign-ins and keys stored on this Mac</h2><p class='section-intro'>Programs you run, including AI tools, generally can reach what you can reach. These are the places where sign-in material lives on this Mac. Only whether they exist is reported, never their contents.</p>")
    if cred["present"] or cred["ssh_keys"]:
        parts.append("<ul class='plain'>%s</ul>" % "".join(
            "<li><b>%s</b> <code>%s</code> — %s</li>" % (esc(c["label"]), esc(c["path"]), esc(c["plain"])) for c in cred["present"]))
        parts.append("<p class='small'>SSH key files: %d. Keys currently loaded in the SSH agent: %d.</p>" % (cred["ssh_keys"], cred["agent_identities"]))
    else:
        parts.append("<p>None of the usual developer credential folders were found.</p>")

    parts.append("<h2>What this report can't see</h2><ul class='plain'>"
                 "<li>AI tools not in its built-in list, and AI used only on websites (nothing is installed for those).</li>"
                 "<li>Browser extensions, including AI extensions in Chrome, Safari or Firefox.</li>"
                 "<li>Anything macOS keeps private unless Full Disk Access is granted.</li>"
                 "<li>Whether you are currently signed in to a connected service.</li></ul>")

    parts.append("<details><summary>Technical details</summary><p class='small'>Environment variable names visible to programs started from a terminal (values are never shown):</p>"
                 "<p class='small'>%s</p></details>" % (esc(", ".join(data["env_names"])) or "none"))
    parts.append("<footer>Generated by sidk.py. Re-run it any time; a JSON copy of this report is saved next to it so you can compare over time.</footer></main></body></html>")
    return "".join(parts)


# ---------------------------------------------------------------- main

INTRO = """
Sidk
====
This will look at this Mac and write a plain-English list of:
  - which AI tools are installed,
  - what each one can do, and
  - why people typically have them.

It only READS. It does not change settings, install anything, or send anything
off this Mac. Passwords and keys are never shown; only whether they exist.
"""


def main():
    global CAT
    parser = argparse.ArgumentParser(description="Plain-English inventory of AI tools on this Mac.")
    parser.add_argument("--out", help="folder to save the report in (default: Desktop)")
    parser.add_argument("--no-open", action="store_true", help="don't open the report when finished")
    parser.add_argument("--yes", action="store_true", help="skip the 'press Return' prompt")
    args = parser.parse_args()

    print(INTRO)
    if sys.stdin.isatty() and not args.yes:
        try:
            input("Press Return to start (or Ctrl-C to cancel)... ")
        except (KeyboardInterrupt, EOFError):
            print("\nCancelled. Nothing was scanned.")
            return 1

    with open(os.path.join(HERE, "catalog.json"), "r", encoding="utf-8") as fh:
        CAT = catalog = json.load(fh)

    print("Looking for AI tools...")
    apps, procs = installed_apps(), running_processes()
    tools = detect_tools(catalog, apps, procs, editor_extensions())
    print("  found %d" % len(tools))
    print("Looking for connected services...")
    project_paths = claude_project_folders()
    connectors = find_connectors(catalog, project_paths)
    print("  found %d" % len(connectors))
    print("Checking settings, permissions and background items...")
    settings = claude_settings()
    grants = privacy_grants(catalog, tools)
    add_detected_notes(tools, connectors, settings, grants)
    order = {"running": 0, "installed": 1, "traces": 2}
    tools.sort(key=lambda t: (order[t["status"]], t["name"]))

    data = {
        "generated": datetime.datetime.now().strftime("%B %d, %Y at %I:%M %p").replace(" 0", " "),
        "system": "macOS " + (platform.mac_ver()[0] or platform.release()),
        "tools": tools,
        "capabilities": build_capability_view(catalog, tools),
        "connectors": connectors,
        "claude_settings": settings,
        "project_folders": project_paths,
        "grants": grants,
        "background": background_items(catalog),
        "listening": listening_servers(tools),
        "outbound": outbound_connections(tools),
        "credentials": credential_stores(catalog),
        "env_names": environment_names(),
    }

    out_dir = expand(args.out) if args.out else (os.path.join(HOME, "Desktop") if os.path.isdir(os.path.join(HOME, "Desktop")) else HOME)
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M")
    html_path = os.path.join(out_dir, "sidk-report-%s.html" % stamp)
    json_path = os.path.join(out_dir, "sidk-report-%s.json" % stamp)
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(render_report(data))
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(json.loads(tilde(json.dumps(data))), fh, indent=2)

    print("\nDone. Nothing on this Mac was changed.")
    print("Report: " + tilde(html_path))
    print("Data:   " + tilde(json_path))
    if not grants["readable"]:
        print("Note: macOS privacy permissions couldn't be read (needs Full Disk Access). The report explains how.")
    if not args.no_open and sys.platform == "darwin":
        subprocess.run(["open", html_path])
    return 0


CAT = {}

if __name__ == "__main__":
    sys.exit(main())
