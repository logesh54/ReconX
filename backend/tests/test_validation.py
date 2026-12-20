"""Target parsing, validation, scope classification and allowlist rules."""

from __future__ import annotations

import pytest

from reconx.core.validation import (
    TargetValidationError,
    detect_and_validate_target,
    is_public_ip,
    normalize_allowlist,
    target_allowed,
    validate_target,
)


# --------------------------------------------------------------------------- domains
@pytest.mark.parametrize("raw,expected", [
    ("example.com", "example.com"),
    ("Example.COM", "example.com"),
    ("example.com.", "example.com"),
    ("  sub.example.com  ", "sub.example.com"),
    ("a-b.c-d.example.co.uk", "a-b.c-d.example.co.uk"),
    ("xn--bcher-kva.example", "xn--bcher-kva.example"),
    ("bücher.example", "xn--bcher-kva.example"),
    ("123.example.com", "123.example.com"),
])
def test_valid_domains(raw, expected):
    t = validate_target(raw)
    assert t.kind == "domain"
    assert t.value == expected
    assert t.is_global is True
    assert t.raw == raw


@pytest.mark.parametrize("raw", [
    "", "   ", "localhost", "no_dots", ".example.com", "-bad.example.com",
    "bad-.example.com", "a..b.com", "example.123", "exa mple.com",
    "https://example.com", "example.com/path", "example.com:8080", "user@example.com",
    "a" * 64 + ".com", ("a" * 60 + ".") * 5 + "com",
])
def test_invalid_targets(raw):
    with pytest.raises(TargetValidationError):
        validate_target(raw)


def test_empty_error_code():
    with pytest.raises(TargetValidationError) as exc:
        validate_target("   ")
    assert exc.value.code == "empty_target"


def test_scheme_error_code():
    with pytest.raises(TargetValidationError) as exc:
        validate_target("https://example.com")
    assert exc.value.code == "invalid_target"
    assert "bare hostname" in exc.value.message


def test_local_domain_names_are_not_global():
    for name in ("printer.local", "db.internal", "foo.lan", "router.home", "host.localhost"):
        t = validate_target(name)
        assert t.kind == "domain"
        assert t.is_global is False
        assert "local_name" in t.flags


# --------------------------------------------------------------------------- IPs
@pytest.mark.parametrize("raw,kind", [
    ("8.8.8.8", "ipv4"),
    ("1.1.1.1", "ipv4"),
    ("2606:4700:4700::1111", "ipv6"),
    ("2001:4860:4860::8888", "ipv6"),
])
def test_public_ips(raw, kind):
    t = validate_target(raw)
    assert t.kind == kind
    assert t.value == raw
    assert t.is_global is True


@pytest.mark.parametrize("raw,kind", [("192.0.2.10", "ipv4"), ("198.51.100.7", "ipv4"),
                                      ("203.0.113.9", "ipv4"), ("2001:db8::1", "ipv6")])
def test_documentation_ranges_are_usable(raw, kind):
    """The spec example `reconx scan 192.0.2.10` must work."""
    t = validate_target(raw)
    assert t.kind == kind
    assert t.is_global is True
    assert t.flags == ("documentation",)


@pytest.mark.parametrize("raw,flag", [
    ("10.0.0.5", "private"),
    ("172.16.5.4", "private"),
    ("192.168.1.1", "private"),
    ("127.0.0.1", "loopback"),
    ("::1", "loopback"),
    ("169.254.1.2", "link_local"),
    ("fe80::1", "link_local"),
    ("100.64.0.1", "shared"),
    ("fc00::1", "private"),
    ("224.0.0.1", "multicast"),
    ("0.0.0.0", "unspecified"),
    ("::ffff:10.0.0.1", "private"),
])
def test_restricted_ips(raw, flag):
    t = validate_target(raw)
    assert t.is_global is False
    assert flag in t.flags


@pytest.mark.parametrize("raw", [
    "169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254",
    "::ffff:169.254.169.254", "fe80::a9fe:a9fe",
])
def test_metadata_endpoints_are_never_valid(raw):
    with pytest.raises(TargetValidationError) as exc:
        validate_target(raw)
    assert exc.value.code == "metadata_endpoint"


# --------------------------------------------------------------------------- allowlist
def test_public_allowed_by_default():
    assert target_allowed(validate_target("example.com"), []) is True
    assert target_allowed(validate_target("8.8.8.8"), []) is True
    assert target_allowed(validate_target("192.0.2.10"), []) is True


def test_private_requires_allowlist():
    info = validate_target("10.0.1.5")
    assert target_allowed(info, []) is False
    assert target_allowed(info, ["10.0.0.0/8"]) is True
    assert target_allowed(info, ["10.1.0.0/16"]) is False
    assert target_allowed(info, ["10.0.1.5"]) is True
    assert target_allowed(validate_target("127.0.0.1"), ["127.0.0.0/8"]) is True
    assert target_allowed(validate_target("fd00::1"), ["fd00::/8"]) is True


def test_allowlist_cannot_enable_metadata_endpoints():
    # metadata IPs are rejected at validation time, even with a wide allowlist
    for raw in ("169.254.169.254", "100.100.100.200"):
        with pytest.raises(TargetValidationError) as exc:
            validate_target(raw)
        assert exc.value.code == "metadata_endpoint"
    # defense in depth: even a hand-built TargetInfo is refused by target_allowed
    from reconx.core.validation import TargetInfo

    fake = TargetInfo(raw="169.254.169.254", value="169.254.169.254", kind="ipv4", is_global=True)
    assert target_allowed(fake, ["169.254.0.0/16", "0.0.0.0/0"]) is False


def test_local_domains_need_allowlist_entries():
    t = validate_target("db.lab.internal")
    assert target_allowed(t, []) is False
    assert target_allowed(t, ["*.lab.internal"]) is True
    assert target_allowed(t, ["lab.internal"]) is True
    assert target_allowed(t, ["other.internal"]) is False
    assert target_allowed(validate_target("lab.internal"), ["*.lab.internal"]) is True
    assert target_allowed(validate_target("printer.local"), ["*.local"]) is True


def test_normalize_allowlist():
    out = normalize_allowlist([
        " 10.0.0.1/8 ", "10.0.0.0/8", "10.0.0.0/8", "Example.COM", "*.lab.internal",
        "", "not a domain", "999.1.1.1", "2001:DB8::/32", "host.lab.internal ",
    ])
    assert out == ["10.0.0.0/8", "example.com", "*.lab.internal", "2001:db8::/32", "host.lab.internal"]
    assert normalize_allowlist(None) == []


def test_detect_alias_and_as_dict():
    t = detect_and_validate_target("Example.com.")
    d = t.as_dict()
    assert d == {"raw": "Example.com.", "value": "example.com", "kind": "domain",
                 "is_global": True, "flags": []}


def test_is_public_ip():
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("10.0.0.1") is False
    assert is_public_ip("169.254.169.254") is False
    assert is_public_ip("not-an-ip") is False
