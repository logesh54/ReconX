"""TLS/SSL analysis - certificates, protocol support, HSTS and testssl.sh (Phase 5).

Contact module (authorized active mode only): connects to port 443 of the target
host and its in-scope resolved subdomains (max 6 hosts). Every host must resolve
to public/analyzable addresses only (`web_utils.safe_resolve_ips`). Connections
are raw sockets through Python's `ssl` module plus HTTP HEAD/GET Range requests for
the HSTS header. testssl.sh (pinned v3.2.5, optional) runs once per scan against
the apex host.

Per host: certificate subject/issuer/SAN/validity, chain, signature algorithm and
key details (openssl if present), handshake per TLS protocol version, HSTS.
Findings from our own checks are `confirmed` facts (expired certificate, hostname
mismatch, self-signed, legacy protocol handshake, HSTS missing = observation).
testssl.sh severities are reported as `observation` findings quoting the tool.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

from ...db.models import TlsCertificate, utcnow
from ...core import tools as tools_mod
from ...core.validation import TargetValidationError, validate_target
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register
from .. import web_utils as web

log = logging.getLogger("reconx.modules.tls_analysis")

SPEC = ModuleSpec(
    name="tls_analysis",
    title="TLS/SSL analysis",
    description="Certificates (issuer, SAN, validity, chain), protocol support, HSTS and testssl.sh assessment.",
    activity="contact",
    phase=5,
    order=80,
    timeout_s=300,
)

TLS_PORT = 443
MAX_TLS_HOSTS = 6
CONNECT_TIMEOUT_S = 6.0
TESTSSL_TIMEOUT_S = 150.0
EXPIRING_DAYS = 30

PROTOCOL_VERSIONS = ("TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3")
_PROTO_MAP = {
    "TLSv1": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}
LEGACY_PROTOCOLS = ("TLSv1", "TLSv1.1")
_SEVERITY_MAP = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# --------------------------------------------------------------------------- parsers
def _fmt_dn(seq: Any) -> str:
    """Format ssl._ssl._test_decode_cert subject/issuer sequence into 'k=v, k=v'."""
    parts: list[str] = []
    if not seq:
        return ""
    for rdn in seq:
        items = rdn if isinstance(rdn, (list, tuple)) else [rdn]
        for pair in items:
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                parts.append(f"{pair[0]}={pair[1]}")
            elif isinstance(pair, str) and pair:
                parts.append(pair)
    return ", ".join(parts)[:500]


def _cert_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(str(value).replace(" GMT", "").strip(), "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _iso(dt: datetime | None) -> str | None:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(str(value), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def decode_cert_pem(pem: str) -> dict[str, Any]:
    """Decode a PEM certificate via CPython's stdlib decoder (no network)."""
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
        fh.write(pem)
        name = fh.name
    try:
        info = ssl._ssl._test_decode_cert(name)  # type: ignore[attr-defined]
    finally:
        try:
            os.unlink(name)
        except OSError:
            pass
    san: list[str] = []
    for kind, value in info.get("subjectAltName", ()):
        if kind in ("DNS", "IP Address") and value:
            san.append(str(value))
    return {
        "subject": _fmt_dn(info.get("subject")),
        "issuer": _fmt_dn(info.get("issuer")),
        "san": san,
        "valid_from": _iso(_cert_date(info.get("notBefore"))),
        "valid_until": _iso(_cert_date(info.get("notAfter"))),
        "serial": str(info.get("serialNumber")) if info.get("serialNumber") is not None else None,
        "version": info.get("version"),
    }


def parse_x509_text(text: str) -> dict[str, Any]:
    """Extract signature algorithm + public key type/bits from `openssl x509 -noout -text`."""
    out: dict[str, Any] = {"signature_algorithm": None, "public_key_type": None, "key_bits": None}
    if not text:
        return out
    m = re.search(r"Signature Algorithm:\s*([A-Za-z0-9._-]+)", text)
    if m:
        out["signature_algorithm"] = m.group(1)[:64]
    m = re.search(r"Public Key Algorithm:\s*([A-Za-z0-9._-]+)", text)
    if m:
        out["public_key_type"] = m.group(1)[:32]
    m = re.search(r"Public-Key:\s*\((\d+)\s+bit\)", text)
    if m:
        out["key_bits"] = int(m.group(1))
    return out


def _openssl_text(pem: str) -> str | None:
    """`openssl x509 -noout -text` on a PEM string; None when openssl is unavailable."""
    import shutil

    exe = shutil.which("openssl")
    if not exe:
        return None
    try:
        proc = subprocess.run(
            [exe, "x509", "-noout", "-text"],
            input=pem, capture_output=True, text=True, timeout=8,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode == 0 else None


def hostname_matches(host: str, san: list[str], subject: str = "") -> bool:
    """RFC 6125-style match: exact SAN/CN or single-label wildcard. IP hosts need IP SAN."""
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return False
    names = [str(v).strip().lower().rstrip(".") for v in (san or []) if str(v).strip()]
    if not names and subject:
        m = re.search(r"commonName=([^,]+)", subject)
        if m:
            names = [m.group(1).strip().lower()]
    is_ip = _is_ip(host)
    for name in names:
        if is_ip:
            if name == host:
                return True
            continue
        if name == host:
            return True
        if name.startswith("*.") and not host.startswith("*."):
            suffix = name[1:]  # ".example.com"
            if host.endswith(suffix) and host.count(".") == name.count("."):
                return True
    return False


def _is_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _cert_status(cert: dict[str, Any], now: datetime) -> dict[str, Any]:
    valid_until = _parse_iso(cert.get("valid_until"))
    valid_from = _parse_iso(cert.get("valid_from"))
    expired = bool(valid_until and valid_until <= now)
    not_yet = bool(valid_from and valid_from > now)
    days_left = int((valid_until - now).total_seconds() // 86400) if valid_until else None
    expiring_soon = bool(valid_until and not expired and (valid_until - now) <= timedelta(days=EXPIRING_DAYS))
    self_signed = bool(cert.get("subject") and cert.get("subject") == cert.get("issuer"))
    return {"expired": expired, "not_yet_valid": not_yet, "expiring_soon": expiring_soon,
            "days_left": days_left, "self_signed": self_signed}


# --------------------------------------------------------------------------- network seams
def _handshake(host: str, ip: str, port: int = TLS_PORT, *,
               min_v: Any = None, max_v: Any = None, timeout: float = CONNECT_TIMEOUT_S) -> dict[str, Any]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if min_v is not None:
        ctx.minimum_version = min_v
    if max_v is not None:
        ctx.maximum_version = max_v
    with socket.create_connection((ip, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            chain_ders: list[bytes] = []
            fn = getattr(tls, "get_unverified_chain", None)
            if callable(fn):
                try:
                    chain = fn() or []
                    chain_ders = [bytes(c) for c in chain if isinstance(c, (bytes, bytearray)) and c]
                except Exception:
                    chain_ders = []
            cipher = tls.cipher() or (None, None, None)
            return {
                "der": bytes(der) if der else b"",
                "chain_ders": chain_ders,
                "version": tls.version(),
                "cipher": cipher[0],
                "bits": cipher[2] if len(cipher) > 2 else None,
            }


def collect_certificate(host: str, port: int = TLS_PORT) -> dict[str, Any]:
    """Fetch + decode the leaf certificate and chain for `host:port`."""
    ips, err = web.safe_resolve_ips(host)
    if err or not ips:
        raise RuntimeError(err or f"no public address resolved for {host}")
    hs = _handshake(host, ips[0], port)
    if not hs.get("der"):
        raise RuntimeError("server presented no certificate")
    leaf_pem = ssl.DER_cert_to_PEM_cert(hs["der"])
    info = decode_cert_pem(leaf_pem)
    chain: list[dict[str, Any]] = []
    for der in (hs.get("chain_ders") or [hs["der"]])[:6]:
        try:
            ci = decode_cert_pem(ssl.DER_cert_to_PEM_cert(der))
        except Exception:
            continue
        chain.append({"subject": ci["subject"], "issuer": ci["issuer"],
                      "valid_from": ci["valid_from"], "valid_until": ci["valid_until"]})
    if not chain:
        chain = [{"subject": info["subject"], "issuer": info["issuer"],
                  "valid_from": info["valid_from"], "valid_until": info["valid_until"]}]
    extra = parse_x509_text(_openssl_text(leaf_pem) or "")
    return {
        "host": host, "port": port,
        "subject": info["subject"], "issuer": info["issuer"], "san": info["san"],
        "valid_from": info["valid_from"], "valid_until": info["valid_until"],
        "serial": info["serial"], "version": info["version"],
        "signature_algorithm": extra["signature_algorithm"],
        "public_key_type": extra["public_key_type"], "key_bits": extra["key_bits"],
        "chain": chain,
        "handshake_protocol": hs.get("version"), "handshake_cipher": hs.get("cipher"),
    }


def probe_protocols(host: str, port: int = TLS_PORT) -> list[dict[str, Any]]:
    """Try a handshake restricted to each TLS protocol version (5 s each)."""
    ips, err = web.safe_resolve_ips(host)
    if err or not ips:
        return [{"version": v, "supported": False, "cipher": None, "error": err or "unresolved"} for v in PROTOCOL_VERSIONS]
    out: list[dict[str, Any]] = []
    for ver in PROTOCOL_VERSIONS:
        entry: dict[str, Any] = {"version": ver, "supported": False, "cipher": None, "error": None}
        try:
            hs = _handshake(host, ips[0], port, min_v=_PROTO_MAP[ver], max_v=_PROTO_MAP[ver], timeout=5.0)
            entry["supported"] = True
            entry["cipher"] = hs.get("cipher")
        except Exception as exc:
            entry["error"] = f"{type(exc).__name__}: {exc}"[:160]
        out.append(entry)
    return out


def check_hsts(host: str, port: int = TLS_PORT, *, target: Any = None) -> dict[str, Any]:
    """GET the root URL once (no redirects) through the pinned probe and read HSTS."""
    if target is None:
        try:
            target = validate_target(host)
        except TargetValidationError as exc:
            return {"hsts": False, "header": None, "status": None,
                    "error": f"invalid host: {exc.message}"[:160]}
    url = (f"https://{web.host_for_url(host)}:{port}/" if port != TLS_PORT
           else f"https://{web.host_for_url(host)}/")
    try:
        res = web.probe_url(url, target=target, follow=False, timeout=6.0)
    except Exception as exc:
        return {"hsts": False, "header": None, "status": None, "error": f"{type(exc).__name__}: {exc}"[:160]}
    if res.get("error"):
        return {"hsts": False, "header": None, "status": res.get("status"),
                "error": str(res["error"])[:160]}
    val = (res.get("headers") or {}).get("strict-transport-security")
    return {"hsts": bool(val), "header": val[:200] if val else None,
            "status": res.get("status"), "error": None}


def resolve_apex_target(host: str) -> tuple[list[str], str | None]:
    """Scope/public-address resolution used before launching testssl.sh."""
    return web.safe_resolve_ips(host)


def parse_testssl_json(text: str) -> dict[str, Any]:
    """Parse testssl.sh flat JSON output; dedupe findings per certificate/IP.

    Keeps severities LOW..CRITICAL with a real finding string. WARN/INFO/OK and
    placeholder `--` entries are not issues. Entries are deduplicated by
    (id without per-cert suffix, severity, finding).
    """
    empty = {"issues": [], "entries_total": 0, "severity_counts": {}}
    if not text:
        return dict(empty, parse_error=True)
    try:
        data = json.loads(text)
    except ValueError:
        return dict(empty, parse_error=True)
    entries: list[Any] = []
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        sr = data.get("scanResult")
        if isinstance(sr, list):
            entries = sr
        elif isinstance(sr, dict):
            entries = [sr]
    counts: dict[str, int] = {}
    seen: set[tuple[str, str, str]] = set()
    issues: list[dict[str, Any]] = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        sev_raw = str(e.get("severity") or "").upper()
        counts[sev_raw or "?"] = counts.get(sev_raw or "?", 0) + 1
        mapped = _SEVERITY_MAP.get(sev_raw)
        if not mapped:
            continue
        finding = str(e.get("finding") or "").strip()
        if not finding or finding in ("--", "-", "n/a", "N/A"):
            continue
        ident = str(e.get("id") or "").strip()
        if not ident:
            continue
        base_id = ident.split(" <")[0]
        key = (base_id, sev_raw, finding)
        if key in seen:
            continue
        seen.add(key)
        cve = e.get("cve")
        issues.append({"id": ident[:120], "severity": mapped, "finding": finding[:300],
                       "cve": cve if isinstance(cve, str) and cve.strip() else None})
    issues.sort(key=lambda i: (_SEVERITY_RANK.get(i["severity"], 9), i["id"]))
    return {"issues": issues, "entries_total": len(entries), "severity_counts": counts}


def run_testssl(host: str, port: int = TLS_PORT, *, timeout_s: float = TESTSSL_TIMEOUT_S,
                resolved_ip: str | None = None) -> dict[str, Any]:
    """Run testssl.sh (optional) with --protocols --headers --server-defaults.

    The host must already resolve to a public/analyzable address (`resolved_ip`, or checked
    here); testssl is given `--ip <vetted-ip>` so it never performs its own DNS lookup.
    """
    tool = tools_mod.find_tool("testssl")
    if not tool or not tool.get("available") or not tool.get("path"):
        return {"tool": "testssl.sh", "installed": False, "ok": False, "issues": [],
                "entries_total": 0, "severity_counts": {}, "error": "not installed"}
    if not resolved_ip:
        ips, err = web.safe_resolve_ips(host)
        if err or not ips:
            return {"tool": "testssl.sh", "installed": True, "ok": False, "issues": [],
                    "entries_total": 0, "severity_counts": {},
                    "error": f"scope check failed: {err or 'no public address resolved'}"}
        resolved_ip = ips[0]
    workdir = tempfile.mkdtemp(prefix="reconx-testssl-")
    tmp_path = os.path.join(workdir, "testssl.json")
    try:
        os.chmod(workdir, 0o700)
    except OSError:
        pass
    host_port = f"{web.host_for_url(host)}:{port}"
    argv = [str(tool["path"]), "--quiet", "--color", "0", "--warnings", "batch",
            "--jsonfile", tmp_path, "--protocols", "--headers", "--server-defaults",
            "--ip", resolved_ip, host_port]
    try:
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout_s,
                                  stdin=subprocess.DEVNULL)
            err_text, timed_out = proc.stderr or "", False
        except subprocess.TimeoutExpired:
            err_text, timed_out = "", True
        text = ""
        try:
            with open(tmp_path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            text = ""
        parsed = parse_testssl_json(text)
        error: str | None = None
        if timed_out:
            error = f"timed out after {timeout_s:g}s"
        elif parsed.get("parse_error") or not text:
            error = "no JSON output" + (f": {err_text.strip()[:160]}" if err_text.strip() else "")
        return {"tool": "testssl.sh", "installed": True, "ok": bool(text) and not parsed.get("parse_error") and not timed_out,
                "issues": parsed["issues"], "entries_total": parsed["entries_total"],
                "severity_counts": parsed["severity_counts"], "error": error}
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


# --------------------------------------------------------------------------- helpers for run()
def _protocol_summary(protocols: list[dict[str, Any]]) -> dict[str, Any]:
    supported = [p["version"] for p in protocols if p.get("supported")]
    legacy = [v for v in supported if v in LEGACY_PROTOCOLS]
    return {"supported": supported, "legacy": legacy}


def _host_findings(host: str, cert: dict[str, Any], status: dict[str, Any],
                   protocols: list[dict[str, Any]], hsts: dict[str, Any]) -> list[dict[str, Any]]:
    """Our own confirmed facts for one host (expired/mismatch/self-signed/legacy/HSTS)."""
    out: list[dict[str, Any]] = []
    if status["expired"]:
        out.append({
            "title": f"TLS certificate expired on {host}",
            "description": (
                f"Certificate for {host} (subject {cert.get('subject') or 'unknown'}, issuer {cert.get('issuer') or 'unknown'}) "
                f"expired on {cert.get('valid_until')}. Confirmed from the certificate presented on port {TLS_PORT}."
            ),
            "severity": "medium", "classification": "confirmed", "confidence": "high",
        })
    elif status["not_yet_valid"]:
        out.append({
            "title": f"TLS certificate not yet valid on {host}",
            "description": f"Certificate valid_from is {cert.get('valid_from')}, in the future relative to the scan time.",
            "severity": "medium", "classification": "confirmed", "confidence": "high",
        })
    elif status["expiring_soon"]:
        out.append({
            "title": f"TLS certificate expires soon on {host} ({status['days_left']} day(s))",
            "description": f"Certificate valid_until is {cert.get('valid_until')}, within {EXPIRING_DAYS} days of the scan.",
            "severity": "low", "classification": "confirmed", "confidence": "high",
        })
    if status["not_yet_valid"]:
        pass
    if not hostname_matches(host, cert.get("san") or [], cert.get("subject") or ""):
        san_text = ", ".join((cert.get("san") or [])[:8]) or "none"
        out.append({
            "title": f"TLS certificate does not match hostname {host}",
            "description": (
                f"The certificate presented for {host} lists SAN entries: {san_text}. "
                "A client validating certificates would reject this hostname. Confirmed from the certificate contents."
            ),
            "severity": "medium", "classification": "confirmed", "confidence": "high",
        })
    if status["self_signed"]:
        out.append({
            "title": f"TLS certificate is self-signed on {host}",
            "description": f"Certificate subject equals issuer ({cert.get('subject') or 'unknown'}).",
            "severity": "low", "classification": "confirmed", "confidence": "high",
        })
    for legacy_ver in _protocol_summary(protocols)["legacy"]:
        out.append({
            "title": f"Legacy TLS protocol enabled: {legacy_ver} on {host}",
            "description": (
                f"A TLS handshake restricted to {legacy_ver} succeeded against {host}:{TLS_PORT}. "
                "Deprecated protocols should be disabled; support may depend on both server and local TLS policy. "
                "Confirmed by direct connection."
            ),
            "severity": "medium", "classification": "confirmed", "confidence": "high",
        })
    if hsts.get("error") is None and hsts.get("hsts") is False:
        out.append({
            "title": f"HSTS header not set for {host}",
            "description": "The HTTPS response did not include a Strict-Transport-Security header. Informational hardening observation.",
            "severity": "info", "classification": "observation", "confidence": "high",
        })
    return out


def _build_findings_for_testssl(host: str, ts: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for issue in ts.get("issues") or []:
        out.append({
            "title": f"testssl.sh: {issue['id']}: {issue['finding']}"[:200],
            "description": (
                f"testssl.sh reported severity {issue['severity'].upper()} for id '{issue['id']}' on {host}:{TLS_PORT}: "
                f"{issue['finding']}" + (f" (cve {issue['cve']})" if issue.get("cve") else "")
                + ". Severity is as assigned by testssl.sh; recorded as an observation from the scanner output."
            ),
            "severity": issue["severity"], "classification": "observation", "confidence": "high",
        })
    return out


# --------------------------------------------------------------------------- module runner
def run(ctx: ModuleContext) -> ModuleResult:
    if not ctx.authorized:
        ctx.log("TLS analysis requires explicit authorization (active mode).", level="WARNING")
        return ModuleResult(status="skipped", summary="Authorization required for TLS analysis")

    started = time.monotonic()
    hosts = web.collect_web_hosts(ctx, max_hosts=MAX_TLS_HOSTS)
    now_dt = utcnow()
    findings = 0
    evidence_count = 0
    tls_hosts = 0
    certificates = 0
    expired = 0
    expiring_soon = 0
    not_yet = 0
    mismatch = 0
    self_signed = 0
    legacy_hosts = 0
    hsts_missing = 0
    testssl_ran = False
    testssl_issues = 0
    testssl_note: str | None = None
    host_summaries: list[dict[str, Any]] = []
    error_hosts = 0

    for host in hosts:
        cert: dict[str, Any] | None = None
        cert_error: str | None = None
        try:
            cert = collect_certificate(host, TLS_PORT)
        except Exception as exc:  # connection errors must never crash the module
            cert_error = f"{type(exc).__name__}: {exc}"[:300]

        protocols: list[dict[str, Any]] = []
        hsts: dict[str, Any] = {"hsts": False, "header": None, "status": None, "error": None}
        cert_status: dict[str, Any] = {}
        host_findings: list[dict[str, Any]] = []
        if cert is not None:
            tls_hosts += 1
            try:
                protocols = probe_protocols(host, TLS_PORT)
            except Exception as exc:
                protocols = []
                cert_error = (cert_error + "; " if cert_error else "") + f"protocol probe failed: {type(exc).__name__}: {exc}"[:200]
            try:
                hsts = check_hsts(host, TLS_PORT, target=ctx.target)
            except Exception as exc:
                hsts = {"hsts": False, "header": None, "status": None, "error": f"{type(exc).__name__}: {exc}"[:160]}
            cert_status = _cert_status(cert, now_dt)
            if cert_status["expired"]:
                expired += 1
            if cert_status["expiring_soon"]:
                expiring_soon += 1
            if cert_status["not_yet_valid"]:
                not_yet += 1
            if cert_status["self_signed"]:
                self_signed += 1
            if not hostname_matches(host, cert.get("san") or [], cert.get("subject") or ""):
                mismatch += 1
            legacy = _protocol_summary(protocols)["legacy"]
            if legacy:
                legacy_hosts += 1
            if hsts.get("error") is None and hsts.get("hsts") is False:
                hsts_missing += 1
            host_findings = _host_findings(host, cert, cert_status, protocols, hsts)

            ctx.db.add(TlsCertificate(
                scan_id=ctx.scan_id, hostname=host, port=TLS_PORT,
                subject=cert.get("subject"), issuer=cert.get("issuer"),
                san_json=cert.get("san"), valid_from=cert.get("valid_from"), valid_until=cert.get("valid_until"),
                signature_algorithm=cert.get("signature_algorithm"),
                public_key_type=cert.get("public_key_type"), key_bits=cert.get("key_bits"),
                chain_json=cert.get("chain"),
                protocols_json=[{"version": p["version"], "supported": bool(p.get("supported")),
                                 "cipher": p.get("cipher")} for p in protocols],
                ciphers_json=[p["cipher"] for p in protocols if p.get("supported") and p.get("cipher")],
                hsts=hsts.get("hsts") if hsts.get("error") is None else None,
                source="ssl + openssl",
                raw_json={
                    "serial": cert.get("serial"), "cert_version": cert.get("version"),
                    "handshake_protocol": cert.get("handshake_protocol"), "handshake_cipher": cert.get("handshake_cipher"),
                    "hsts_header": hsts.get("header"), "hsts_status": hsts.get("status"),
                    "protocol_details": protocols,
                    "status": cert_status,
                },
                collected_at=now_dt,
            ))
            certificates += 1

        evidence_payload = {
            "host": host, "port": TLS_PORT, "certificate": cert,
            "protocols": [{"version": p["version"], "supported": bool(p.get("supported")),
                           "cipher": p.get("cipher"), "error": p.get("error")} for p in protocols],
            "hsts": hsts, "error": cert_error,
        }
        ev_id = ctx.record_evidence(
            "tls_certificate", evidence_payload,
            source="Direct TLS handshake (Python ssl)", source_url=f"https://{host}/",
            note=(f"TLS certificate for {host}:{TLS_PORT}: "
                  + (f"subject {cert.get('subject')}; issuer {cert.get('issuer')}; valid until {cert.get('valid_until')}"
                     if cert else f"handshake failed ({cert_error})")),
            collected_at=now_dt,
        )
        evidence_count += 1

        if cert is None:
            error_hosts += 1
            ctx.add_finding(
                f"TLS not available on {host}:{TLS_PORT}",
                description=(
                    f"TLS handshake to {host} on port {TLS_PORT} failed: {cert_error}. "
                    "Observation from a direct connection attempt; the service may use another port or be down."
                ),
                severity="info", classification="observation", confidence="medium",
                category="tls", evidence_id=ev_id,
            )
            findings += 1
        else:
            for f in host_findings:
                ctx.add_finding(f["title"], description=f["description"], severity=f["severity"],
                                classification=f["classification"], confidence=f["confidence"],
                                category="tls", evidence_id=ev_id)
                findings += 1

        host_summaries.append({
            "hostname": host, "has_tls": cert is not None,
            "subject": cert.get("subject") if cert else None,
            "issuer": cert.get("issuer") if cert else None,
            "valid_until": cert.get("valid_until") if cert else None,
            "expired": bool(cert_status.get("expired")), "expiring_soon": bool(cert_status.get("expiring_soon")),
            "hostname_match": (hostname_matches(host, cert.get("san") or [], cert.get("subject") or "") if cert else None),
            "self_signed": bool(cert_status.get("self_signed")),
            "hsts": hsts.get("hsts") if hsts.get("error") is None else None,
            "protocols": _protocol_summary(protocols)["supported"],
            "legacy_protocols": _protocol_summary(protocols)["legacy"],
            "error": cert_error,
        })

    # testssl.sh runs once against the target apex host (first host)
    if hosts:
        apex = hosts[0]
        apex_ips, apex_err = resolve_apex_target(apex)
        if apex_err or not apex_ips:
            ts = {"tool": "testssl.sh", "installed": True, "ok": False, "issues": [],
                  "entries_total": 0, "severity_counts": {}, "skipped": True,
                  "error": f"scope check failed: {apex_err or 'no public address resolved'}"}
            testssl_note = f"testssl.sh skipped: {apex_err or 'no public address resolved'}"
        else:
            try:
                ts = run_testssl(apex, TLS_PORT, resolved_ip=apex_ips[0])
            except Exception as exc:
                ts = {"tool": "testssl.sh", "installed": True, "ok": False, "issues": [], "entries_total": 0,
                      "severity_counts": {}, "error": f"{type(exc).__name__}: {exc}"[:200]}
            if ts.get("installed") is False:
                testssl_note = "testssl.sh not installed; certificate/protocol checks only"
            elif ts.get("skipped"):
                testssl_note = f"testssl.sh skipped: {ts.get('error')}"
            else:
                testssl_ran = True
                ts_ev = ctx.record_evidence(
                    "testssl_raw", {
                        "host": apex, "port": TLS_PORT, "ok": ts.get("ok"),
                        "entries_total": ts.get("entries_total", 0), "severity_counts": ts.get("severity_counts", {}),
                        "issues": ts.get("issues", []), "error": ts.get("error"),
                    },
                    source="testssl.sh", source_url=f"https://{web.host_for_url(apex)}/",
                    note=(f"testssl.sh assessment of {apex}:{TLS_PORT}: "
                          + (f"{len(ts.get('issues') or [])} issue(s)" if ts.get("ok") else f"error: {ts.get('error')}")),
                    collected_at=now_dt,
                )
                evidence_count += 1
                if ts.get("ok"):
                    for f in _build_findings_for_testssl(apex, ts):
                        ctx.add_finding(f["title"], description=f["description"], severity=f["severity"],
                                        classification=f["classification"], confidence=f["confidence"],
                                        category="tls", evidence_id=ts_ev)
                        findings += 1
                        testssl_issues += 1
                else:
                    testssl_note = f"testssl.sh error: {ts.get('error')}"

    summary_ev = ctx.record_evidence(
        "tls_analysis",
        {"hosts": host_summaries, "testssl": {"host": hosts[0] if hosts else None, "ran": testssl_ran,
                                               "issues": testssl_issues, "note": testssl_note}},
        source="reconx.tls_analysis",
        note=f"TLS/SSL analysis summary for {len(hosts)} host(s)",
        collected_at=now_dt,
    )
    evidence_count += 1

    parts = [f"{len(hosts)} host(s) checked", f"{tls_hosts} with TLS"]
    if error_hosts:
        parts.append(f"{error_hosts} without TLS")
    if expired:
        parts.append(f"{expired} certificate(s) expired")
    if expiring_soon:
        parts.append(f"{expiring_soon} expiring soon")
    if not_yet:
        parts.append(f"{not_yet} not yet valid")
    if mismatch:
        parts.append(f"{mismatch} hostname mismatch")
    if self_signed:
        parts.append(f"{self_signed} self-signed")
    if legacy_hosts:
        parts.append(f"{legacy_hosts} host(s) with legacy TLS protocols")
    if hsts_missing:
        parts.append(f"{hsts_missing} without HSTS")
    if testssl_ran:
        parts.append(testssl_note or f"testssl.sh: {testssl_issues} issue(s)")
    elif testssl_note:
        parts.append(testssl_note)
    summary = "; ".join(parts)

    ctx.log(
        f"TLS analysis: hosts={len(hosts)} tls={tls_hosts} certificates={certificates} expired={expired} "
        f"mismatch={mismatch} self_signed={self_signed} legacy_hosts={legacy_hosts} hsts_missing={hsts_missing} "
        f"testssl_ran={testssl_ran} testssl_issues={testssl_issues} findings={findings} "
        f"evidence={evidence_count} elapsed={time.monotonic() - started:.1f}s"
    )
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={
            "hosts": len(hosts), "tls_hosts": tls_hosts, "certificates": certificates,
            "expired": expired, "expiring_soon": expiring_soon, "not_yet_valid": not_yet,
            "hostname_mismatch": mismatch, "self_signed": self_signed,
            "legacy_protocol_hosts": legacy_hosts, "hsts_missing": hsts_missing,
            "testssl_ran": testssl_ran, "testssl_issues": testssl_issues,
            "evidence": evidence_count, "findings": findings,
        },
        details={"hosts": host_summaries, "testssl": {"ran": testssl_ran, "issues": testssl_issues, "note": testssl_note},
                 "summary_evidence_id": summary_ev},
    )


register(SPEC, run)
