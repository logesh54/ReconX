"""External security tool discovery (capability-based, never crashes if missing).

Key subtlety: `/usr/bin/httpx` on Kali is the Python *httpx CLI*, NOT
ProjectDiscovery httpx. We therefore probe candidate binaries and require the
output to identify the expected tool (`match` substring).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..paths import app_root, tools_dir, tools_manifest


@dataclass(frozen=True)
class ToolSpec:
    name: str
    phase: int
    purpose: str
    args: tuple[str, ...] = ("--version",)
    binary: str = ""
    match: str | None = None  # lowercase substring required in probe output
    version_regex: str = r"(\d+\.\d+(?:\.\d+)?)"
    app_tools: bool = False  # located under <app_root>/tools (e.g. testssl.sh)
    kind: str = "optional"  # optional | recommended
    install_hint: str = ""

    def __post_init__(self):
        if not self.binary:
            object.__setattr__(self, "binary", self.name)


TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec("subfinder", 3, "Passive subdomain enumeration", ("-version",),
             match="version", install_hint="go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ToolSpec("amass", 3, "Passive subdomain enumeration (OWASP Amass)", ("-version",),
             install_hint="apt install amass"),
    ToolSpec("assetfinder", 3, "Passive subdomain discovery", ("--help",),
             match="assetfinder", install_hint="go install github.com/tomnomnom/assetfinder@latest"),
    ToolSpec("dnsx", 3, "Bulk DNS resolution", ("-version",),
             install_hint="go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"),
    ToolSpec("httpx", 4, "HTTP probing / tech detection (ProjectDiscovery)", ("-version",),
             match="projectdiscovery", install_hint="go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ToolSpec("wafw00f", 4, "WAF fingerprinting", ("--version",),
             install_hint="pipx install wafw00f"),
    ToolSpec("whatweb", 4, "Web technology fingerprinting", ("--version",),
             install_hint="apt install whatweb"),
    ToolSpec("naabu", 6, "Fast port discovery", ("-version",),
             install_hint="go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
    ToolSpec("nmap", 6, "Service/version detection", ("--version",),
             install_hint="apt install nmap"),
    ToolSpec("testssl", 5, "TLS/SSL configuration analysis", ("--version",),
             binary="testssl.sh", app_tools=True, match="testssl.sh",
             install_hint="re-run ./install.sh (downloads testssl.sh with pinned SHA-256)"),
    ToolSpec("openssl", 5, "TLS certificate/chain inspection", ("version",),
             match="openssl", kind="recommended", install_hint="apt install openssl"),
    ToolSpec("whois", 3, "WHOIS fallback for registration data", ("--version",),
             kind="recommended", install_hint="apt install whois"),
)

_CACHE: dict[str, tuple[float, list[dict]]] = {}
_CACHE_TTL = 20.0


def _search_dirs() -> list[Path]:
    dirs: list[Path] = []
    env_dirs = os.environ.get("RECONX_TOOL_DIRS", "")
    for d in env_dirs.split(os.pathsep):
        if d:
            dirs.append(Path(d).expanduser())
    dirs.extend([
        Path.home() / "go" / "bin",
        Path.home() / ".local" / "bin",
        Path("/usr/local/bin"), Path("/usr/bin"), Path("/bin"),
        Path("/usr/local/sbin"), Path("/usr/sbin"),
    ])
    seen: list[Path] = []
    for d in dirs:
        if d not in seen:
            seen.append(d)
    return seen


def _testssl_candidates() -> list[Path]:
    out: list[Path] = []
    env = os.environ.get("RECONX_TESTSSL")
    if env:
        out.append(Path(env).expanduser())
    out.append(tools_dir() / "testssl.sh" / "testssl.sh")
    td = tools_dir()
    if td.is_dir():
        for child in sorted(td.glob("testssl.sh-*/testssl.sh"), reverse=True):
            out.append(child)
    # manifest recorded path
    mf = tools_manifest()
    if mf.is_file():
        try:
            import json

            data = json.loads(mf.read_text())
            for item in data.get("tools", []):
                if item.get("name") == "testssl" and item.get("path"):
                    out.append(Path(item["path"]))
        except Exception:
            pass
    return out


def _candidates(spec: ToolSpec) -> list[Path]:
    if spec.app_tools:
        paths: list[Path] = []
        for c in _testssl_candidates():
            if c.is_file():
                paths.append(c)
        return paths
    found: list[Path] = []
    for d in _search_dirs():
        c = d / spec.binary
        if c.is_file() and os.access(c, os.X_OK) and c not in found:
            found.append(c)
    return found


def _probe(spec: ToolSpec, path: Path) -> tuple[bool, str | None, str]:
    """Run the version probe. Returns (ok, version, note)."""
    cmd = ["bash", str(path), *spec.args] if spec.app_tools or path.suffix == ".sh" else [str(path), *spec.args]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=6,
            env={**os.environ, "PATH": os.environ.get("PATH", "") + os.pathsep + str(Path.home() / "go" / "bin")},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, None, f"probe failed: {type(exc).__name__}"
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    low = output.lower()
    # "not found"/usage errors mean this is not the expected binary
    if spec.match and spec.match.lower() not in low and spec.name != "subfinder":
        return False, None, "different tool with the same name"
    m = re.search(spec.version_regex, output)
    version = m.group(1) if m else None
    if spec.name == "subfinder":
        m2 = re.search(r"Current Version:\s*v?([\d.]+)", output)
        version = m2.group(1) if m2 else version
        if "current version" not in low:
            return False, None, "unexpected output"
    if spec.name == "httpx":
        m2 = re.search(r"Current Version:\s*v?([\d.]+)", output)
        version = m2.group(1) if m2 else version
    return True, version, "ok"


def discover_tools(*, refresh: bool = False) -> list[dict]:
    """Return availability/version info for every known integration."""
    key = "tools"
    now = time.monotonic()
    if not refresh and key in _CACHE and now - _CACHE[key][0] < _CACHE_TTL:
        return _CACHE[key][1]

    results: list[dict] = []
    for spec in TOOL_SPECS:
        status = {
            "name": spec.name, "binary": spec.binary, "phase": spec.phase,
            "purpose": spec.purpose, "kind": spec.kind, "available": False,
            "path": None, "version": None, "note": "not found",
            "install_hint": spec.install_hint,
        }
        for cand in _candidates(spec):
            ok, version, note = _probe(spec, cand)
            if ok:
                status.update(available=True, path=str(cand), version=version, note="ok")
                break
            status["note"] = note
        results.append(status)
    _CACHE[key] = (now, results)
    return results


def find_tool(name: str) -> dict | None:
    for t in discover_tools():
        if t["name"] == name:
            return t
    return None


def clear_tools_cache() -> None:
    _CACHE.clear()


def tools_summary() -> dict:
    tools = discover_tools()
    return {
        "available": sum(1 for t in tools if t["available"]),
        "total": len(tools),
        "tools": tools,
        "app_root": str(app_root()),
    }
