"""Port & service discovery - authorized active mode only (Phase 6).

Contact module: connects to TCP ports of the target. Every host is resolved with
`resolve_host_ips`, which applies the same allowlist policy as target validation:
public addresses are allowed; non-public addresses (private, loopback, link-local,
CGNAT, documentation/reserved) need an explicit `security.allowed_targets` entry;
cloud metadata endpoints are never allowed even when allowlisted. Tools always
connect to the vetted IP (no second DNS lookup).

Tool flow:
  1. `naabu -top-ports 100 -scan-type c` (connect scan) discovers open TCP ports.
  2. `nmap -sT -Pn -n -sV --version-light` runs against the discovered ports (or
     `--top-ports 100` when naabu is missing/failed) and parses XML output for
     service/product/version. If naabu found ports but nmap is missing/fails, the
     naabu ports are stored without service details.

Stored: `open_ports` row per open port + `port_scan` evidence per host + one
`port_analysis` summary evidence. Findings are informational only: one per host
listing observed open ports (service details from nmap); no vulnerability claims.
"""

from __future__ import annotations

import json
import logging
import socket
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Any

from ...core import tools as tools_mod
from ...core.validation import TargetValidationError, target_allowed, validate_target
from ...db.models import OpenPort, utcnow
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register
from .. import web_utils as web

log = logging.getLogger("reconx.modules.port_service")

SPEC = ModuleSpec(
    name="port_service",
    title="Port & service discovery",
    description="Authorized top-100 TCP port discovery (naabu) with nmap service/version detection.",
    activity="contact",
    phase=6,
    order=90,
    timeout_s=420,
)

MAX_PORT_HOSTS = 3
MAX_IPS_PER_HOST = 2
MAX_TOTAL_IPS = 3
NAABU_TOP_PORTS = "100"
NAABU_TIMEOUT_S = 60.0
NMAP_TIMEOUT_S = 110.0
MAX_BANNER = 200


# --------------------------------------------------------------------------- resolution (scope-aware)
def resolve_host_ips(host: str, *, allowlist: list[str] | None = None) -> tuple[list[str], list[str], str | None]:
    """Resolve `host` -> (allowed_ips, blocked_ips, error). Never contacts a port."""
    host = (host or "").strip().lower()
    if not host or len(host) > 253 or any(ch in host for ch in "/ @?#'\""):
        return [], [], "invalid host"
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return [], [], f"DNS resolution failed: {exc}"[:160]
    except OSError as exc:
        return [], [], f"resolve error: {type(exc).__name__}: {exc}"[:160]
    ips = sorted({info[4][0] for info in infos if info and len(info) >= 5})
    if not ips:
        return [], [], "no addresses resolved"
    allowed: list[str] = []
    blocked: list[str] = []
    for ip in ips:
        try:
            t = validate_target(ip)
        except TargetValidationError:
            blocked.append(ip)
            continue
        if t.kind in ("ipv4", "ipv6") and target_allowed(t, allowlist):
            allowed.append(ip)
        else:
            blocked.append(ip)
    if not allowed:
        return [], blocked, f"blocked: resolved address(es) {', '.join(blocked)} are outside the allowlisted scope"
    return allowed, blocked, None


# --------------------------------------------------------------------------- parse helpers
def parse_naabu_json(text: str) -> list[int]:
    """Parse naabu `-json` lines -> sorted unique TCP ports."""
    ports: set[int] = set()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        proto = str(obj.get("protocol") or "tcp").lower()
        if proto not in ("tcp", ""):
            continue
        port = obj.get("port")
        if isinstance(port, int) and 1 <= port <= 65535:
            ports.add(port)
    return sorted(ports)


def parse_nmap_xml(text: str) -> list[dict[str, Any]]:
    """Parse nmap XML -> open port/service entries."""
    out: list[dict[str, Any]] = []
    raw = text or ""
    start = raw.find("<nmaprun")
    if start < 0:
        return out
    try:
        root = ET.fromstring(raw[start:])
    except ET.ParseError:
        return out
    for port_el in root.iter("port"):
        try:
            port = int(port_el.attrib.get("portid", "0"))
        except ValueError:
            continue
        if not (1 <= port <= 65535):
            continue
        proto = str(port_el.attrib.get("protocol") or "tcp").lower()
        state_el = port_el.find("state")
        state = str(state_el.attrib.get("state") or "") if state_el is not None else ""
        if state and state != "open":
            continue
        svc = port_el.find("service")
        service = product = version = None
        banner = None
        if svc is not None:
            service = (svc.attrib.get("name") or "").strip() or None
            product = (svc.attrib.get("product") or "").strip()[:120] or None
            version = (svc.attrib.get("version") or "").strip()[:64] or None
            extra = (svc.attrib.get("extrainfo") or "").strip()
            parts = [p for p in (service, product, version) if p]
            text_val = " ".join(parts) + (f" ({extra})" if extra else "")
            banner = text_val[:MAX_BANNER] if text_val else None
        out.append({"port": port, "protocol": proto, "state": "open", "service": service,
                    "product": product, "version": version, "banner": banner})
    out.sort(key=lambda p: (p["port"], p["protocol"]))
    return out


# --------------------------------------------------------------------------- tool wrappers
def _run_binary(argv: list[str], timeout_s: float) -> tuple[str, str, int | None, bool]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s,
                              stdin=subprocess.DEVNULL)
        return proc.stdout or "", proc.stderr or "", proc.returncode, False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        return out, "", None, True
    except OSError as exc:
        return "", f"{type(exc).__name__}: {exc}", None, False


def run_naabu(ip: str, *, timeout_s: float = NAABU_TIMEOUT_S) -> dict[str, Any]:
    """Run naabu top-100 TCP connect scan against `ip` (already vetted)."""
    tool = tools_mod.find_tool("naabu")
    if not tool or not tool.get("available") or not tool.get("path"):
        return {"tool": "naabu", "installed": False, "ok": False, "ports": [], "error": "not installed", "argv": []}
    argv = [str(tool["path"]), "-host", ip, "-top-ports", NAABU_TOP_PORTS, "-scan-type", "c",
            "-json", "-silent", "-rate", "300", "-timeout", "1000"]
    out, err, rc, timed_out = _run_binary(argv, timeout_s)
    ports = parse_naabu_json(out)
    error: str | None = None
    if timed_out:
        error = f"timed out after {timeout_s:g}s"
    elif rc not in (0, None) and not ports:
        error = f"exit code {rc}" + (f": {err.strip()[:160]}" if err.strip() else "")
    return {"tool": "naabu", "installed": True, "ok": error is None, "ports": ports, "error": error,
            "argv": argv[:6] + ["..."] if len(argv) > 6 else argv}


def run_nmap(ip: str, ports: list[int] | None, *, timeout_s: float = NMAP_TIMEOUT_S) -> dict[str, Any]:
    """Run nmap connect scan with light version detection; None ports -> top 100."""
    tool = tools_mod.find_tool("nmap")
    if not tool or not tool.get("available") or not tool.get("path"):
        return {"tool": "nmap", "installed": False, "ok": False, "ports": [], "error": "not installed", "argv": []}
    argv = [str(tool["path"]), "-sT", "-Pn", "-n", "-sV", "--version-light", "--max-retries", "1",
            "-oX", "-", "--host-timeout", f"{max(10, int(timeout_s * 0.8))}s"]
    if ports:
        argv += ["-p", ",".join(str(p) for p in sorted(set(ports)))]
    else:
        argv += ["--top-ports", "100"]
    argv.append(ip)
    out, err, rc, timed_out = _run_binary(argv, timeout_s)
    parsed = parse_nmap_xml(out) if "<nmaprun" in (out or "") else []
    error: str | None = None
    if timed_out:
        error = f"timed out after {timeout_s:g}s"
    elif "<nmaprun" not in (out or ""):
        error = f"no XML output (exit {rc})" + (f": {err.strip()[:140]}" if err.strip() else "")
    return {"tool": "nmap", "installed": True, "ok": error is None, "ports": parsed, "error": error,
            "argv": argv[:4] + ["..."] if len(argv) > 4 else argv}


# --------------------------------------------------------------------------- scanning
def _scan_ip(ip: str) -> dict[str, Any]:
    rec: dict[str, Any] = {"ip": ip, "discovery": None, "naabu": None, "nmap": None, "ports": [],
                           "source": None, "error": None}
    naabu = run_naabu(ip)
    rec["naabu"] = {"installed": naabu.get("installed"), "ok": bool(naabu.get("ok")),
                    "ports": list(naabu.get("ports") or []), "error": naabu.get("error")}
    nmap: dict[str, Any] | None
    if naabu.get("ok"):
        ports = list(naabu.get("ports") or [])
        rec["discovery"] = "naabu"
        if not ports:
            nmap = None
            rec["error"] = None
        else:
            nmap = run_nmap(ip, ports)
    else:
        rec["discovery"] = "nmap" if naabu.get("installed") is False else "nmap (naabu error)"
        nmap = run_nmap(ip, None)

    if nmap is not None:
        rec["nmap"] = {"installed": nmap.get("installed"), "ok": bool(nmap.get("ok")),
                       "ports": len(nmap.get("ports") or []), "error": nmap.get("error")}
        if nmap.get("ok"):
            rec["ports"] = list(nmap.get("ports") or [])
            rec["source"] = "naabu+nmap" if rec["discovery"] == "naabu" else "nmap"
        elif rec["discovery"] == "naabu" and rec["naabu"]["ports"]:
            # keep discovered ports without service details
            rec["ports"] = [{"port": p, "protocol": "tcp", "state": "open", "service": None,
                             "product": None, "version": None, "banner": None}
                            for p in rec["naabu"]["ports"]]
            rec["source"] = "naabu"
            rec["error"] = f"nmap service detection failed: {nmap.get('error')}"
        else:
            rec["error"] = nmap.get("error")
    else:
        rec["source"] = "naabu" if rec["ports"] or rec["discovery"] == "naabu" else None
    return rec


def _fmt_port(p: dict[str, Any]) -> str:
    svc = p.get("service") or "unknown"
    prod = " ".join(x for x in (p.get("product"), p.get("version")) if x)
    return f"{p['port']}/{p.get('protocol', 'tcp')} {svc}" + (f" ({prod})" if prod else "")


# --------------------------------------------------------------------------- runner
def run(ctx: ModuleContext) -> ModuleResult:
    if not ctx.authorized:
        ctx.log("Port scanning requires explicit authorization (active mode).", level="WARNING")
        return ModuleResult(status="skipped", summary="Authorization required for port scanning")

    started = time.monotonic()
    allowlist = ctx.settings.get("security.allowed_targets", []) or []
    hosts = web.collect_web_hosts(ctx, max_hosts=MAX_PORT_HOSTS)
    now = utcnow()
    evidence_count = 0
    findings = 0
    total_ips = 0
    blocked_total = 0
    open_ports_total = 0
    hosts_with_ports = 0
    naabu_used = False
    nmap_used = False
    service_detected = False
    recorded: dict[str, dict[str, Any]] = {}
    host_rows: list[dict[str, Any]] = []

    for host in hosts:
        host_rec: dict[str, Any] = {"host": host, "ips": [], "blocked_ips": [], "open_ports": 0, "error": None}
        ips, blocked, err = resolve_host_ips(host, allowlist=allowlist)
        host_rec["blocked_ips"] = blocked
        blocked_total += len(blocked)
        if err:
            host_rec["error"] = err
        else:
            for ip in ips[:MAX_IPS_PER_HOST]:
                if ip in recorded:
                    rec = recorded[ip]
                    host_rec["ips"].append({"ip": ip, "reused": True, "open_ports": len(rec["ports"]),
                                            "discovery": None, "source": rec["source"], "error": rec["error"]})
                    host_rec["open_ports"] += len(rec["ports"])
                    continue
                if len(recorded) >= MAX_TOTAL_IPS:
                    host_rec["ips"].append({"ip": ip, "error": "IP scan budget exhausted"})
                    continue
                rec = _scan_ip(ip)
                recorded[ip] = rec
                total_ips += 1
                if rec["naabu"] is not None and rec["naabu"].get("installed") is not False:
                    naabu_used = True
                if rec["nmap"] is not None and rec["nmap"].get("installed") is not False:
                    nmap_used = True
                if any(p.get("service") for p in rec["ports"]):
                    service_detected = True
                for p in rec["ports"]:
                    ctx.db.add(OpenPort(
                        scan_id=ctx.scan_id, ip=ip, port=int(p["port"]), protocol=str(p.get("protocol") or "tcp"),
                        state="open", service=p.get("service"), product=p.get("product"),
                        version=p.get("version"), banner=p.get("banner"),
                        source=rec.get("source"), collected_at=now,
                    ))
                open_ports_total += len(rec["ports"])
                host_rec["ips"].append({"ip": ip, "reused": False, "open_ports": len(rec["ports"]),
                                        "discovery": rec["discovery"], "source": rec["source"],
                                        "error": rec["error"]})
                host_rec["open_ports"] += len(rec["ports"])
        if host_rec["open_ports"] > 0:
            hosts_with_ports += 1

        ev_payload = {"host": host, "ips": host_rec["ips"], "blocked_ips": host_rec["blocked_ips"],
                      "open_ports": host_rec["open_ports"], "error": host_rec["error"]}
        ip_text = ", ".join(i["ip"] for i in host_rec["ips"]) or "no IP"
        ev_id = ctx.record_evidence(
            "port_scan", ev_payload,
            source="naabu + nmap (TCP connect scan, top 100 ports)",
            note=f"Port scan for {host} ({ip_text}): {host_rec['open_ports']} open port(s)",
            collected_at=now,
        )
        evidence_count += 1

        if host_rec["error"] and not host_rec["ips"]:
            ctx.add_finding(
                f"Port scan skipped for {host}",
                description=f"No port scan was performed for {host}: {host_rec['error']}. "
                            "Non-public addresses require an explicit security.allowed_targets entry; "
                            "cloud metadata endpoints are never allowed.",
                severity="info", classification="observation", confidence="high",
                category="ports", evidence_id=ev_id,
            )
            findings += 1
        elif host_rec["open_ports"] > 0:
            per_ip = []
            for ip_info in host_rec["ips"]:
                rec = recorded.get(ip_info["ip"])
                if not rec or not rec["ports"]:
                    continue
                per_ip.append(f"{ip_info['ip']}: " + ", ".join(_fmt_port(p) for p in rec["ports"]))
            ctx.add_finding(
                f"Open ports observed on {host} ({host_rec['open_ports']})",
                description=(
                    f"Open TCP ports detected on {host}: " + "; ".join(per_ip) + ". "
                    "Discovery via naabu top-100 connect scan; service/version via nmap -sV --version-light "
                    "(service banners are self-reported by the service). Exposure depends on the host's "
                    "intended role; this is an informational inventory observation, not a vulnerability finding."
                ),
                severity="info", classification="informational", confidence="high",
                category="ports", evidence_id=ev_id,
            )
            findings += 1
        host_rows.append(host_rec)

    ip_rows = [{"ip": rec["ip"], "discovery": rec["discovery"], "source": rec["source"],
                "open_ports": len(rec["ports"]), "error": rec["error"],
                "ports": [{"port": p["port"], "protocol": p.get("protocol"), "service": p.get("service"),
                           "product": p.get("product"), "version": p.get("version")}
                          for p in rec["ports"]]}
               for rec in recorded.values()]
    tools_info = {"naabu": naabu_used, "nmap": nmap_used}
    sum_ev = ctx.record_evidence(
        "port_analysis",
        {"hosts": host_rows, "ips": ip_rows, "tools": tools_info,
         "note": "Open ports and services from naabu/nmap connect scans of allowlisted IPs only."},
        source="reconx.port_service",
        note=f"Port analysis: {total_ips} IP(s), {open_ports_total} open port(s)",
        collected_at=now,
    )
    evidence_count += 1

    parts = [f"{len(hosts)} host(s)/{total_ips} IP(s) scanned"]
    if blocked_total:
        parts.append(f"{blocked_total} IP(s) blocked by scope")
    parts.append(f"{open_ports_total} open port(s) on {hosts_with_ports} host(s)")
    parts.append("discovery: naabu" if naabu_used else "discovery: nmap --top-ports 100")
    if service_detected:
        parts.append("service detection: nmap -sV")
    summary = "; ".join(parts)

    ctx.log(
        f"Port service scan: hosts={len(hosts)} ips={total_ips} blocked={blocked_total} "
        f"open_ports={open_ports_total} hosts_with_ports={hosts_with_ports} tools={tools_info} "
        f"findings={findings} evidence={evidence_count} elapsed={time.monotonic() - started:.1f}s"
    )
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={"hosts": len(hosts), "ips_scanned": total_ips, "ips_blocked": blocked_total,
                "open_ports": open_ports_total, "hosts_with_open_ports": hosts_with_ports,
                "evidence": evidence_count, "findings": findings},
        details={"hosts": host_rows, "ips": ip_rows, "tools": tools_info, "summary_evidence_id": sum_ev},
    )


register(SPEC, run)
