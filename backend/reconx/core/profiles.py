"""Scan profiles: which modules a profile is composed of.

Modules that are declared but not registered in the current build are simply
reported as `unavailable` by the API (honest capability reporting) - the core
never pretends a module exists.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ProfileDef:
    id: str
    title: str
    description: str
    default_mode: str  # passive | active
    modules: tuple[str, ...]
    icon: str = "scan"


PROFILES: tuple[ProfileDef, ...] = (
    ProfileDef(
        id="quick_recon",
        title="Quick Recon",
        description="Fast passive pass: domain registration + DNS records.",
        default_mode="passive",
        modules=("scope_check", "domain_intel", "dns_intel"),
        icon="zap",
    ),
    ProfileDef(
        id="full_passive",
        title="Full Passive Recon",
        description="Everything passive: RDAP, DNS, subdomains, IP intelligence, CDN, email security, related assets.",
        default_mode="passive",
        modules=("scope_check", "domain_intel", "dns_intel", "subdomain_discovery",
                 "ip_intel", "cdn_detection", "email_security", "related_assets"),
        icon="layers",
    ),
    ProfileDef(
        id="domain_intelligence",
        title="Domain Intelligence",
        description="Registration, DNS, email security and certificate-linked assets.",
        default_mode="passive",
        modules=("scope_check", "domain_intel", "dns_intel", "email_security", "related_assets"),
        icon="globe",
    ),
    ProfileDef(
        id="ip_intelligence",
        title="IP Intelligence",
        description="RDAP, ASN, ownership and reverse DNS for an IP address.",
        default_mode="passive",
        modules=("scope_check", "ip_intel"),
        icon="server",
    ),
    ProfileDef(
        id="infrastructure_discovery",
        title="Infrastructure Discovery",
        description="Active reconnaissance: HTTP, security headers, TLS, WAF, technologies, authorized port scanning.",
        default_mode="active",
        modules=("scope_check", "subdomain_discovery", "http_analysis", "security_headers",
                 "tech_fingerprint", "cdn_detection", "waf_detection", "tls_analysis",
                 "port_service"),
        icon="network",
    ),
    ProfileDef(
        id="custom",
        title="Custom Scan",
        description="Choose individual registered modules.",
        default_mode="passive",
        modules=("scope_check",),
        icon="sliders",
    ),
)

_BY_ID = {p.id: p for p in PROFILES}


def get_profile(profile_id: str) -> ProfileDef | None:
    return _BY_ID.get(profile_id)


def profile_ids() -> list[str]:
    return [p.id for p in PROFILES]
