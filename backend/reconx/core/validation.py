"""Target parsing, validation and scope classification.

Security posture:
  * global unicast targets are allowed by default (passive recon is harmless)
  * private / loopback / link-local / CGNAT / ULA / multicast / unspecified
    targets are refused unless explicitly allowlisted in settings
    (security.allowed_targets)
  * cloud metadata endpoints are *never* valid targets, allowlist or not
  * RFC 5737 / RFC 3849 documentation ranges are harmless and allowed
    (the spec example `reconx scan 192.0.2.10` must work)
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass

LOCAL_DOMAIN_SUFFIXES = (
    ".local", ".localhost", ".localdomain", ".internal", ".lan", ".home", ".home.arpa",
)

METADATA_IPS = frozenset(
    ipaddress.ip_address(x)
    for x in ("169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254", "fe80::a9fe:a9fe")
)

_SHARED_NETS = (ipaddress.ip_network("100.64.0.0/10"),)
_DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")


class TargetValidationError(ValueError):
    """Raised for syntactically invalid or disallowed targets."""

    def __init__(self, message: str, code: str = "invalid_target"):
        super().__init__(message)
        self.message = message
        self.code = code


@dataclass(frozen=True)
class TargetInfo:
    raw: str
    value: str
    kind: str  # domain | ipv4 | ipv6
    is_global: bool
    flags: tuple[str, ...] = ()

    def as_dict(self) -> dict:
        return {
            "raw": self.raw,
            "value": self.value,
            "kind": self.kind,
            "is_global": self.is_global,
            "flags": list(self.flags),
        }


def _ipv4_effective(ip: ipaddress.IPv4Address | ipaddress.IPv6Address):
    """Unwrap IPv4-mapped IPv6 addresses for classification."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _validate_ip(raw: str, ip) -> TargetInfo:
    eff = _ipv4_effective(ip)
    if ip in METADATA_IPS or eff in METADATA_IPS:
        raise TargetValidationError(
            "Cloud metadata endpoints are never valid scan targets.", "metadata_endpoint"
        )

    flags: list[str] = []
    if any(eff in net for net in _DOC_NETS):
        flags.append("documentation")
        return TargetInfo(raw=raw, value=str(ip), kind=f"ipv{ip.version}",
                          is_global=True, flags=tuple(flags))

    restricted = False
    if eff.is_loopback:
        flags.append("loopback"); restricted = True
    if eff.is_link_local:
        flags.append("link_local"); restricted = True
    if eff.is_multicast:
        flags.append("multicast"); restricted = True
    if eff.is_unspecified:
        flags.append("unspecified"); restricted = True
    if any(eff in net for net in _SHARED_NETS):
        flags.append("shared"); restricted = True
    if eff.is_private and not restricted:
        flags.append("private"); restricted = True
    if eff.is_reserved and not restricted and not eff.is_private:
        flags.append("reserved"); restricted = True

    return TargetInfo(raw=raw, value=str(ip), kind=f"ipv{ip.version}",
                      is_global=not restricted, flags=tuple(flags))


def _validate_domain(raw: str, s: str) -> TargetInfo:
    if "://" in s or "/" in s or "?" in s or "#" in s or "@" in s:
        raise TargetValidationError(
            "Enter a bare hostname or IP address (no scheme, port or path).", "invalid_target"
        )
    s = s.rstrip(".")
    if not s:
        raise TargetValidationError("Target is empty.", "empty_target")
    if len(s) > 253:
        raise TargetValidationError("Domain name is too long (max 253 characters).", "invalid_domain")
    try:
        ascii_domain = s.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetValidationError("Domain name is not valid IDNA.", "invalid_domain") from exc

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise TargetValidationError(
            "Domain must contain at least one dot, e.g. example.com.", "invalid_domain"
        )
    for label in labels:
        if not _LABEL_RE.match(label):
            raise TargetValidationError(f"Invalid domain label: {label!r}.", "invalid_domain")
    if not _TLD_RE.match(labels[-1]):
        raise TargetValidationError(f"Invalid top-level domain: {labels[-1]!r}.", "invalid_domain")
    if all(label.isdigit() for label in labels):
        raise TargetValidationError("Numeric-only host is not a valid domain.", "invalid_domain")

    local = any(ascii_domain == suf[1:] or ascii_domain.endswith(suf) for suf in LOCAL_DOMAIN_SUFFIXES)
    flags = ("local_name",) if local else ()
    return TargetInfo(raw=raw, value=ascii_domain, kind="domain", is_global=not local, flags=flags)


def validate_target(raw: str) -> TargetInfo:
    """Parse and validate a user-supplied target (domain, IPv4 or IPv6)."""
    if not isinstance(raw, str):
        raise TargetValidationError("Target must be a string.", "invalid_target")
    raw_value = raw
    s = raw.strip().lower()
    if not s:
        raise TargetValidationError("Target is empty.", "empty_target")
    if len(s) > 320:
        raise TargetValidationError("Target is too long.", "invalid_target")

    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return _validate_domain(raw_value, s)
    return _validate_ip(raw_value, ip)


# Explicit alias used by callers that want the intent spelled out
def detect_and_validate_target(raw: str) -> TargetInfo:
    return validate_target(raw)


def target_allowed(target: TargetInfo, allowlist: Iterable[str] | None) -> bool:
    """Return True when the target may be scanned given the allowlist setting."""
    entries = [str(e).strip().lower() for e in (allowlist or []) if str(e).strip()]
    if target.kind in ("ipv4", "ipv6"):
        ip = ipaddress.ip_address(target.value)
        if ip in METADATA_IPS or _ipv4_effective(ip) in METADATA_IPS:
            return False
        if target.is_global:
            return True
        for entry in entries:
            try:
                if ip in ipaddress.ip_network(entry, strict=False):
                    return True
                continue
            except ValueError:
                pass
            try:
                if ip == ipaddress.ip_address(entry):
                    return True
            except ValueError:
                continue
        return False

    # domain
    if target.is_global:
        return True
    host = target.value
    for entry in entries:
        if entry.startswith("*."):
            suffix = entry[1:]  # ".example.lab"
            if host.endswith(suffix) or host == entry[2:]:
                return True
        elif host == entry or (host.endswith("." + entry)):
            return True
    return False


def normalize_allowlist(entries: Iterable[str] | None) -> list[str]:
    """Sanitize allowlist entries (CIDRs, IPs, domains, *.wildcards)."""
    out: list[str] = []
    for raw in entries or []:
        e = str(raw).strip().lower()
        if not e or e in out or len(e) > 253 or e == "*":
            continue
        if "/" in e:
            try:
                e = str(ipaddress.ip_network(e, strict=False))
            except ValueError:
                continue
        elif e.startswith("*."):
            try:
                base = validate_target(e[2:])
            except TargetValidationError:
                continue
            if base.kind != "domain":
                continue
            e = f"*.{base.value}"
        else:
            try:
                e = str(ipaddress.ip_address(e))
            except ValueError:
                try:
                    info = validate_target(e)
                except TargetValidationError:
                    continue
                if info.kind != "domain":
                    continue
                e = info.value
        if e not in out:
            out.append(e)
    return out


def is_public_ip(value: str) -> bool:
    """True for global unicast IPs. Used by Phase 2+ modules for SSRF checks."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    eff = _ipv4_effective(ip)
    if ip in METADATA_IPS or eff in METADATA_IPS:
        return False
    return bool(eff.is_global)
