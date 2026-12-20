"""Email security analysis - SPF, DMARC, DKIM, MX and DNSSEC (Phase 5).

Passive module: DNS lookups only (dnspython). Domain targets only.

Lookups: MX, apex TXT (SPF), `_dmarc` TXT (DMARC), 10 common DKIM selectors,
DS (DNSSEC delegation). Raw query results are stored as `email_dns` evidence and
the normalized analysis as `email_analysis`; one `email_security` row per scan.

Findings distinguish missing/weak policies (confirmed for record facts,
observation for heuristic exposure such as `Potential email spoofing exposure`).
Email security records are DNS-published policy signals; their enforcement
depends on receiving mail systems.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any

from ...db.models import EmailSecurity, utcnow
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register

log = logging.getLogger("reconx.modules.email_security")

SPEC = ModuleSpec(
    name="email_security",
    title="Email security",
    description="SPF, DMARC, DKIM selectors, MX records and DNSSEC delegation analysis.",
    activity="passive",
    phase=5,
    order=85,
    timeout_s=90,
)

DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim", "20230601")
DNS_TIMEOUT_S = 5.0


# --------------------------------------------------------------------------- seam
def dns_lookup(name: str, rdtype: str, *, timeout: float = DNS_TIMEOUT_S) -> tuple[str, list[str]]:
    """Resolve `name`/`rdtype` -> (rcode, list[str]). Never raises for DNS outcomes."""
    try:
        import dns.exception
        import dns.resolver
    except Exception as exc:  # pragma: no cover - dnspython is a hard dependency of the backend
        return f"ERROR:{type(exc).__name__}", []
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    try:
        answers = resolver.resolve(name, rdtype)
    except Exception as exc:
        cls = type(exc).__name__
        if cls == "NXDOMAIN":
            return "NXDOMAIN", []
        if cls in ("NoAnswer",):
            return "NODATA", []
        if cls in ("NoNameservers", "NotAbsolute"):
            return "SERVFAIL", []
        if cls == "LifetimeTimeout" or cls == "Timeout":
            return "TIMEOUT", []
        return f"ERROR:{cls}", []
    records: list[str] = []
    for rr in answers:
        try:
            if rdtype == "MX":
                records.append(f"{rr.preference} {str(rr.exchange).rstrip('.')}")
            elif rdtype == "TXT":
                parts = getattr(rr, "strings", None)
                if parts is not None:
                    records.append(b"".join(bytes(p) for p in parts).decode("utf-8", "replace"))
                else:
                    records.append(str(rr).strip('"'))
            elif rdtype == "DS":
                records.append(f"{rr.key_tag} {rr.algorithm} {rr.digest_type} {rr.digest.hex().upper()}")
            else:
                records.append(str(rr).strip('"'))
        except Exception:
            continue
    return "NOERROR", records


# --------------------------------------------------------------------------- parsers
def parse_mx(records: list[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for rec in records or []:
        parts = str(rec).strip().split()
        if len(parts) < 2:
            continue
        try:
            pref = int(parts[0])
        except ValueError:
            continue
        exchange = parts[1].rstrip(".").lower()
        if exchange and "." in exchange or len(parts) >= 2:
            out.append({"preference": pref, "exchange": exchange[:253]})
    out.sort(key=lambda e: (e["preference"], e["exchange"]))
    return out


def _spf_records(txt_records: list[str]) -> list[str]:
    return [str(r).strip() for r in (txt_records or []) if str(r).strip().lower().startswith("v=spf1")]


def parse_spf(txt_records: list[str]) -> dict[str, Any] | None:
    """Parse SPF TXT records. Returns None when no SPF record exists."""
    records = _spf_records(txt_records)
    if not records:
        return None
    first = records[0]
    issues: list[dict[str, str]] = []
    if len(records) > 1:
        issues.append({"code": "multiple_records",
                       "detail": f"{len(records)} SPF TXT records found (RFC 7208 permits one; may be a PermError)"})
    mechanisms: list[str] = []
    lookups = 0
    all_qualifier: str | None = None
    all_policy = "none"
    for raw in first.split()[1:]:
        tok = raw.strip()
        if not tok:
            continue
        mechanisms.append(tok)
        low = tok.lower()
        m_all = re.match(r"^([+\-~?]?)(all)$", low)
        if m_all:
            qual = m_all.group(1)
            all_qualifier = qual or "+"
            all_policy = {"-": "hardfail", "~": "softfail", "?": "neutral", "+": "pass_all", "": "pass_all"}[qual]
            continue
        m_lookup = re.match(r"^[+\-~?]?(include|a|mx|ptr|exists)(?:[:/]|$)", low)
        if m_lookup or low.startswith("redirect="):
            lookups += 1
    if len(records) > 1:
        # multiple records: use the first for policy but mark the issue already
        pass
    if all_policy == "pass_all":
        issues.append({"code": "allow_all", "detail": "+all allows any host to send mail for the domain"})
    elif all_policy == "neutral":
        issues.append({"code": "neutral_policy", "detail": "?all is a neutral policy (no enforcement)"})
    elif all_policy == "softfail":
        issues.append({"code": "softfail_policy", "detail": "~all marks unauthorized senders as SoftFail instead of Fail"})
    elif all_policy == "none":
        issues.append({"code": "no_all_mechanism",
                       "detail": "no terminating 'all' mechanism; unmatched senders evaluate to Neutral by default"})
    if lookups > 10:
        issues.append({"code": "lookup_limit_exceeded",
                       "detail": f"{lookups} DNS-lookup mechanisms (RFC 7208 limit is 10, possible PermError)"})
    return {"record": first[:500], "records": len(records), "mechanisms": mechanisms[:40],
            "all_qualifier": all_qualifier, "all": all_policy, "lookups": lookups,
            "lookup_limit_exceeded": lookups > 10, "issues": issues}


_DMARC_VERSION = re.compile(r"^v\s*=\s*DMARC1\b", re.I)


def _dmarc_records(txt_records: list[str]) -> list[str]:
    return [str(r).strip() for r in (txt_records or []) if _DMARC_VERSION.match(str(r).strip())]


def parse_dmarc(txt_records: list[str]) -> dict[str, Any] | None:
    """Parse _dmarc TXT records. Returns None when no DMARC record exists."""
    records = _dmarc_records(txt_records)
    if not records:
        return None
    first = records[0]
    tags: dict[str, str] = {}
    for part in first.split(";"):
        piece = part.strip()
        if not piece or "=" not in piece:
            continue
        k, v = piece.split("=", 1)
        tags[k.strip().lower()] = v.strip()
    issues: list[dict[str, str]] = []
    if len(records) > 1:
        issues.append({"code": "multiple_records",
                       "detail": f"{len(records)} DMARC TXT records found (RFC 7489 permits one)"})
    policy = tags.get("p", "").lower() or None
    if policy is None:
        issues.append({"code": "missing_policy", "detail": "DMARC record has no 'p=' policy tag"})
    elif policy not in ("none", "quarantine", "reject"):
        issues.append({"code": "invalid_policy", "detail": f"unrecognised DMARC policy p={policy}"})
    pct: int | None = None
    if "pct" in tags:
        try:
            pct = int(tags["pct"])
        except ValueError:
            issues.append({"code": "invalid_pct", "detail": f"pct={tags['pct']} is not an integer"})
            pct = None
    return {
        "record": first[:500], "records": len(records), "tags": {k: v[:120] for k, v in tags.items()},
        "policy": policy, "subdomain_policy": (tags.get("sp") or "").lower() or None,
        "pct": pct, "rua": tags.get("rua"), "ruf": tags.get("ruf"),
        "adkim": (tags.get("adkim") or "").lower() or None, "aspf": (tags.get("aspf") or "").lower() or None,
        "issues": issues,
    }


def parse_dkim(records_by_selector: dict[str, list[str]]) -> list[dict[str, Any]]:
    """Parse DKIM TXT records found at the probed selectors."""
    out: list[dict[str, Any]] = []
    for selector in sorted(records_by_selector or {}):
        for raw in records_by_selector[selector] or []:
            rec = str(raw).strip()
            if not rec:
                continue
            low = rec.lower()
            tags: dict[str, str] = {}
            for part in rec.split(";"):
                piece = part.strip()
                if "=" in piece:
                    k, v = piece.split("=", 1)
                    tags[k.strip().lower()] = v.strip()
            version = tags.get("v")
            if "v" in tags and (version or "").upper() != "DKIM1":
                continue  # not a DKIM key record
            if "p" not in tags and "v" not in tags:
                continue
            if (version or "").upper() != "DKIM1" and "p" not in tags and "k" not in tags:
                continue
            key = tags.get("p", "")
            out.append({
                "selector": selector, "record": rec[:300],
                "key_present": bool(key.strip()),
                "key_type": tags.get("k", "").lower() or None,
                "hash": tags.get("h", "").lower() or None,
                "flags": tags.get("t"),
            })
            break
    return out


# --------------------------------------------------------------------------- analysis
def analyze_email(domain: str, raw: dict[str, Any]) -> dict[str, Any]:
    """Turn raw DNS records into normalized fields + findings (no DB access)."""
    mx = parse_mx(raw.get("mx") or [])
    spf = parse_spf(raw.get("txt") or [])
    dmarc = parse_dmarc(raw.get("dmarc_txt") or [])
    dkim = parse_dkim(raw.get("dkim") or {})
    dnssec = bool(raw.get("ds"))
    findings: list[dict[str, Any]] = []
    exposure: list[str] = []

    if spf is None:
        findings.append({
            "title": f"No SPF record found for {domain}",
            "description": f"No TXT record starting with 'v=spf1' was found on {domain}. "
                           "Mail receivers have no SPF policy to evaluate for this domain.",
            "severity": "low", "classification": "confirmed", "confidence": "high",
        })
        exposure.append("no SPF record")
    else:
        for issue in spf["issues"]:
            code = issue["code"]
            if code == "multiple_records":
                findings.append({
                    "title": f"Multiple SPF records found for {domain}",
                    "description": issue["detail"] + ". Multiple SPF TXT records can cause a PermError in RFC 7208 receivers.",
                    "severity": "low", "classification": "confirmed", "confidence": "high",
                })
                exposure.append("multiple SPF records")
            elif code == "allow_all":
                findings.append({
                    "title": f"SPF record allows all senders (+all) for {domain}",
                    "description": f"SPF record: {spf['record']}. '+all' authorizes any sender, which defeats SPF.",
                    "severity": "medium", "classification": "confirmed", "confidence": "high",
                })
                exposure.append("SPF +all allows any sender")
            elif code == "softfail_policy":
                findings.append({
                    "title": f"SPF policy uses softfail (~all) for {domain}",
                    "description": "SPF record ends with ~all. Unauthorized senders are marked SoftFail, not rejected.",
                    "severity": "info", "classification": "observation", "confidence": "high",
                })
            elif code in ("neutral_policy", "no_all_mechanism"):
                findings.append({
                    "title": f"SPF policy is weak for {domain}",
                    "description": issue["detail"] + f" Record: {spf['record']}",
                    "severity": "low", "classification": "confirmed", "confidence": "high",
                })
                exposure.append("SPF policy is not enforcing")
            elif code == "lookup_limit_exceeded":
                findings.append({
                    "title": f"SPF lookup count exceeds 10 for {domain}",
                    "description": issue["detail"] + ". Receivers may return PermError; count is approximate from mechanisms.",
                    "severity": "low", "classification": "observation", "confidence": "medium",
                })

    if dmarc is None:
        findings.append({
            "title": f"No DMARC record found for {domain}",
            "description": f"No TXT record starting with 'v=DMARC1' was found at _dmarc.{domain}. "
                           "Receivers have no DMARC policy for this domain.",
            "severity": "low", "classification": "confirmed", "confidence": "high",
        })
        exposure.append("no DMARC record")
    else:
        policy = dmarc.get("policy")
        if policy == "none":
            findings.append({
                "title": f"DMARC policy is monitor-only (p=none) for {domain}",
                "description": f"DMARC record: {dmarc['record']}. p=none requests no action on failing mail.",
                "severity": "low", "classification": "confirmed", "confidence": "high",
            })
            exposure.append("DMARC p=none (monitor only)")
        pct = dmarc.get("pct")
        if isinstance(pct, int) and 0 <= pct < 100:
            findings.append({
                "title": f"DMARC applies to only {pct}% of messages for {domain}",
                "description": f"DMARC pct={pct}. The policy is applied to a sample of failing messages only.",
                "severity": "info", "classification": "observation", "confidence": "high",
            })
        for issue in dmarc["issues"]:
            code = issue["code"]
            if code == "multiple_records":
                findings.append({
                    "title": f"Multiple DMARC records found for {domain}",
                    "description": issue["detail"] + ". Multiple DMARC records invalidate the policy for receivers.",
                    "severity": "low", "classification": "confirmed", "confidence": "high",
                })
                exposure.append("multiple DMARC records")
            elif code == "missing_policy":
                findings.append({
                    "title": f"DMARC record has no policy tag for {domain}",
                    "description": issue["detail"] + f". Record: {dmarc['record']}",
                    "severity": "low", "classification": "confirmed", "confidence": "high",
                })
                exposure.append("DMARC record missing p= policy")
            elif code == "invalid_policy":
                findings.append({
                    "title": f"DMARC record has an invalid policy for {domain}",
                    "description": issue["detail"] + f". Record: {dmarc['record']}",
                    "severity": "low", "classification": "confirmed", "confidence": "high",
                })
            elif code == "invalid_pct":
                findings.append({
                    "title": f"DMARC record has an invalid pct value for {domain}",
                    "description": issue["detail"] + f". Record: {dmarc['record']}",
                    "severity": "low", "classification": "confirmed", "confidence": "high",
                })

    if not dkim:
        findings.append({
            "title": f"No DKIM TXT records found at common selectors for {domain}",
            "description": f"No DKIM key records were found at {len(DKIM_SELECTORS)} common selectors "
                           "(selectors are chosen by the domain, so this does not prove DKIM is unused).",
            "severity": "info", "classification": "observation", "confidence": "medium",
        })
    else:
        empty = [d for d in dkim if not d["key_present"]]
        if len(empty) == 1:
            d = empty[0]
            findings.append({
                "title": f"DKIM selector '{d['selector']}' has an empty public key ({domain})",
                "description": f"DKIM record for selector {d['selector']}: {d['record']}. An empty 'p=' tag revokes the key.",
                "severity": "low", "classification": "confirmed", "confidence": "high",
            })
        elif len(empty) > 1:
            sels = ", ".join(d["selector"] for d in empty)
            findings.append({
                "title": f"DKIM records for {len(empty)} selectors have an empty public key ({domain})",
                "description": (
                    f"Selectors {sels} each published a DKIM TXT record with an empty 'p=' tag (revoked/nullified key). "
                    "A wildcard null DKIM record is a common way to prevent selector probing; DKIM signing keys are not published "
                    "at these selectors. Confirmed from the DNS records."
                ),
                "severity": "low", "classification": "confirmed", "confidence": "high",
            })

    if not dnssec:
        findings.append({
            "title": f"DNSSEC not enabled for {domain}",
            "description": f"No DS records were found for {domain}; the zone does not appear to be DNSSEC-signed.",
            "severity": "info", "classification": "observation", "confidence": "high",
        })
    if not mx:
        findings.append({
            "title": f"No MX records published for {domain}",
            "description": f"No MX records were returned for {domain}; the domain cannot receive mail via MX (A-record fallback is legacy).",
            "severity": "info", "classification": "observation", "confidence": "high",
        })

    if exposure:
        findings.append({
            "title": f"Potential email spoofing exposure for {domain}",
            "description": (
                "Email authentication is weak or missing: " + "; ".join(exposure) + ". "
                "A sender could attempt spoofing; whether mail is delivered or rejected depends on each receiver's "
                "SPF/DMARC evaluation and reputation checks. This is a configuration exposure observation, not proof of exploitability."
            ),
            "severity": "medium", "classification": "observation", "confidence": "medium",
        })

    return {"domain": domain, "mx": mx, "spf": spf, "dmarc": dmarc, "dkim": dkim, "dnssec": dnssec,
            "issues": [*(spf["issues"] if spf else []), *(dmarc["issues"] if dmarc else [])],
            "findings": findings}


def collect_email_records(domain: str) -> dict[str, Any]:
    """Run all DNS queries for email security analysis (seam-patchable `dns_lookup`)."""
    queries: list[dict[str, Any]] = []

    def q(name: str, rdtype: str) -> tuple[str, list[str]]:
        rcode, records = dns_lookup(name, rdtype)
        queries.append({"name": name, "rdtype": rdtype, "rcode": rcode,
                        "records": [str(r)[:500] for r in (records or [])]})
        return rcode, records or []

    _, mx = q(domain, "MX")
    _, txt = q(domain, "TXT")
    _, dmarc_txt = q(f"_dmarc.{domain}", "TXT")
    dkim: dict[str, list[str]] = {}
    for selector in DKIM_SELECTORS:
        _, recs = q(f"{selector}._domainkey.{domain}", "TXT")
        dkim_records = [r for r in recs if str(r).strip()]
        if dkim_records:
            dkim[selector] = dkim_records
    _, ds = q(domain, "DS")
    return {"queries": queries, "mx": mx, "txt": txt, "dmarc_txt": dmarc_txt, "dkim": dkim, "ds": ds}


# --------------------------------------------------------------------------- runner
def run(ctx: ModuleContext) -> ModuleResult:
    if ctx.target.kind != "domain":
        ctx.log("Email security analysis applies to domain targets only; skipped.", level="INFO")
        return ModuleResult(status="skipped", summary="Email security analysis applies to domain targets")

    started = time.monotonic()
    domain = ctx.target.value
    now = utcnow()
    try:
        raw = collect_email_records(domain)
    except Exception as exc:  # lookups should never raise, but keep the scan alive
        log.warning("email record collection crashed for %s: %s", domain, exc)
        raw = {"queries": [], "mx": [], "txt": [], "dmarc_txt": [], "dkim": {}, "ds": []}
    analysis = analyze_email(domain, raw)

    ctx.record_evidence(
        "email_dns", {"domain": domain, "queries": raw.get("queries") or []},
        source="DNS lookups (dnspython: MX, TXT, DS)",
        note=f"{len(raw.get('queries') or [])} DNS queries for email security of {domain}",
        collected_at=now,
    )
    ev_id = ctx.record_evidence(
        "email_analysis",
        {"domain": domain, "mx": analysis["mx"], "spf": analysis["spf"], "dmarc": analysis["dmarc"],
         "dkim": analysis["dkim"], "dnssec": analysis["dnssec"], "issues": analysis["issues"]},
        source="reconx.email_security",
        note=f"Email security analysis for {domain}: MX={len(analysis['mx'])} SPF={'yes' if analysis['spf'] else 'no'} "
             f"DMARC={'yes' if analysis['dmarc'] else 'no'} DKIM selectors={len(analysis['dkim'])} DNSSEC={analysis['dnssec']}",
        collected_at=now,
    )
    evidence_count = 2

    findings_count = 0
    for f in analysis["findings"]:
        ctx.add_finding(
            f["title"], description=f["description"], severity=f["severity"],
            classification=f["classification"], confidence=f["confidence"],
            category="email", evidence_id=ev_id,
        )
        findings_count += 1

    spf = analysis["spf"]
    dmarc = analysis["dmarc"]
    ctx.db.add(EmailSecurity(
        scan_id=ctx.scan_id, domain=domain,
        mx_json=analysis["mx"], spf_json=spf, dmarc_json=dmarc, dkim_json=analysis["dkim"],
        dnssec=analysis["dnssec"],
        observations_json={
            "issues": analysis["issues"],
            "findings": [{"title": f["title"], "severity": f["severity"], "classification": f["classification"]}
                         for f in analysis["findings"]],
        },
        collected_at=now,
    ))

    spf_part = ("SPF missing" if spf is None else
                "SPF " + {"hardfail": "hardfail (-all)", "softfail": "softfail (~all)", "neutral": "neutral (?all)",
                          "pass_all": "pass-all (+all)", "none": "no 'all' mechanism"}.get(spf["all"], spf["all"]))
    if dmarc is None:
        dmarc_part = "DMARC missing"
    elif dmarc.get("policy"):
        dmarc_part = f"DMARC {dmarc['policy']}"
    else:
        dmarc_part = "DMARC (no p= tag)"
    dkim_with_keys = sum(1 for d in analysis["dkim"] if d["key_present"])
    if analysis["dkim"]:
        dkim_part = (f"DKIM {len(analysis['dkim'])} selector(s)" if dkim_with_keys
                     else f"DKIM {len(analysis['dkim'])} selector record(s) without public key")
    else:
        dkim_part = "DKIM none at common selectors"
    dnssec_part = "DNSSEC enabled" if analysis["dnssec"] else "DNSSEC not enabled"
    summary = (f"{domain}: {len(analysis['mx'])} MX; {spf_part}; {dmarc_part}; {dkim_part}; {dnssec_part}; "
               f"{findings_count} finding(s)")

    ctx.log(
        f"Email security: domain={domain} mx={len(analysis['mx'])} spf={spf['all'] if spf else None} "
        f"dmarc={dmarc.get('policy') if dmarc else None} dkim={len(analysis['dkim'])} dnssec={analysis['dnssec']} "
        f"findings={findings_count} elapsed={time.monotonic() - started:.1f}s"
    )
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={
            "mx_records": len(analysis["mx"]), "spf": spf is not None, "spf_policy": spf["all"] if spf else None,
            "dmarc": dmarc is not None, "dmarc_policy": dmarc.get("policy") if dmarc else None,
            "dkim_selectors": len(analysis["dkim"]), "dkim_with_keys": dkim_with_keys,
            "dnssec": analysis["dnssec"],
            "issues": len(analysis["issues"]), "evidence": evidence_count, "findings": findings_count,
        },
        details={"domain": domain, "evidence_id": ev_id,
                 "mx": analysis["mx"], "spf": spf, "dmarc": dmarc, "dkim": analysis["dkim"],
                 "dnssec": analysis["dnssec"]},
    )


register(SPEC, run)
