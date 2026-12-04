"""Terminal for the agent: detection commands only, no shell.

Allowlist: curl, dig, nslookup, whois, host, openssl s_client, and
python3 analysis scripts (script file only, never -c or -m code). No
pipes, no redirects, no file writes, no package installs, no listeners,
no miners, no background jobs. Every network target passes the same
owner allowlist as fetch_url, after the SSRF check for internal
addresses. python3 may only run .py files from scripts/, backend/scripts/
or local-run/, so tool output cannot turn into arbitrary code execution.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import subprocess
import urllib.parse
from pathlib import Path

from .ssrf import SSRFBlocked, check_host

ALLOWED = {"curl", "dig", "nslookup", "whois", "host", "openssl", "python3"}

ROOT = Path(__file__).resolve().parents[3]
PY_SCRIPT_DIRS = (ROOT / "scripts", ROOT / "backend" / "scripts",
                  ROOT / "local-run")

# Query types that are not targets in a dig/host command line.
_DNS_TYPES = {"a", "aaaa", "mx", "txt", "ns", "soa", "cname", "ptr",
              "srv", "caa", "ds", "dnskey", "any", "axfr", "ixfr",
              "in", "ch", "hs"}

# Flags that bypass target checks, write files, upload, or change the
# host. Refused anywhere. --url would hide the URL from the guard.
DENIED_FLAGS = {
    "-o", "--output", "-O", "--remote-name", "-T", "--upload-file",
    "--data", "-d", "--form", "-F", "--dump-header", "-D", "--output-dir",
    "-c", "--create-dirs", "-K", "--config", "--libcurl", "-w", "--url",
}

# curl flags that reroute the connection away from the checked URL.
CURL_DENIED_FLAGS = {"--proxy", "-x", "--connect-to", "--resolve",
                     "--dns-servers", "--unix-socket",
                     "--abstract-unix-socket"}

TIMEOUT = 30
MAX_OUTPUT = 64 * 1024


def _internal_literal(host: str) -> bool:
    """True for loopback/private/reserved IP literals (SSRF first)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_unspecified)


def _target_host(value: str) -> str:
    """Bare host from a URL, host:port, [ipv6]:port, CIDR or plain host."""
    raw = (value or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        return (urllib.parse.urlparse(raw).hostname or "").lower()
    host = raw.split("/", 1)[0]
    if host.startswith("[") and "]" in host:
        return host[1:host.index("]")].lower()
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host.strip().strip(".").lower()


def _authorize_target_value(value: str) -> None:
    """SSRF first for internal literals, then the owner target allowlist."""
    from . import allowlist as allow
    host = _target_host(value)
    if not host:
        raise PermissionError("empty target")
    if re.fullmatch(r"as\d+", host):  # whois ASN lookup, not a host probe
        return
    if _internal_literal(host):
        check_host(host)  # internal addresses always raise
    ok, why = allow.is_authorized(host)
    if not ok:
        raise PermissionError(why)
    check_host(host)


def _authorize_targets(values: list[str]) -> None:
    for value in values:
        _authorize_target_value(value)


def _check_resolver(value: str) -> None:
    """Resolvers are infrastructure: SSRF-checked, not allowlisted."""
    host = _target_host(value)
    if host:
        check_host(host)


def _check_curl_urls(argv: list[str]) -> None:
    for arg in argv[1:]:
        if arg.startswith("http://") or arg.startswith("https://"):
            _authorize_target_value(arg)


def _dig_targets(argv: list[str]) -> list[str]:
    targets: list[str] = []
    skip = False
    for i, arg in enumerate(argv[1:], 1):
        if skip:
            skip = False
            continue
        if arg in ("-x", "-q"):
            if i + 1 < len(argv):
                targets.append(argv[i + 1])
            skip = True
            continue
        if (arg.startswith("-x") or arg.startswith("-q")) and len(arg) > 2:
            targets.append(arg[2:])
            continue
        if arg in ("-b", "-c", "-f", "-k", "-p", "-t", "-y"):
            skip = True
            continue
        if not arg or arg.startswith(("+", "-", "@")):
            continue
        if arg.lower() in _DNS_TYPES or re.fullmatch(r"type\d+", arg.lower()):
            continue
        targets.append(arg)
    return targets


def _check_dig_resolvers(argv: list[str]) -> None:
    for arg in argv[1:]:
        if arg.startswith("@") and len(arg) > 1:
            _check_resolver(arg[1:])


def _positionals(argv: list[str], value_flags: tuple[str, ...] = ()) -> list[str]:
    out: list[str] = []
    skip = False
    for arg in argv[1:]:
        if skip:
            skip = False
            continue
        if arg in value_flags:
            skip = True
            continue
        if arg.startswith("-"):
            continue
        out.append(arg)
    return out


def _openssl_targets(argv: list[str]) -> list[str]:
    targets: list[str] = []
    for i, arg in enumerate(argv[:-1]):
        if arg in ("-connect", "-servername"):
            targets.append(argv[i + 1])
    return targets


def _check_openssl_proxies(argv: list[str]) -> None:
    for i, arg in enumerate(argv[:-1]):
        if arg == "-proxy":
            _check_resolver(argv[i + 1])


def _check_python_script(argv: list[str]) -> None:
    """python3 may only run repo analysis scripts, never -c/-m code."""
    if len(argv) < 2:
        raise PermissionError("python3 runs a script file only")
    script_arg = argv[1]
    if script_arg.startswith("-"):
        raise PermissionError("python3 runs a script file only, never -c/-m code")
    path = Path(script_arg)
    if not path.is_absolute():
        path = ROOT / path
    try:
        resolved = path.resolve()
    except OSError:
        raise PermissionError("script path cannot be resolved")
    roots = [r.resolve() for r in PY_SCRIPT_DIRS]
    if not any(resolved == root or root in resolved.parents for root in roots):
        raise PermissionError(
            "python3 scripts must live in scripts/, backend/scripts/ or local-run/")
    if resolved.suffix != ".py" or not resolved.is_file():
        raise PermissionError("python3 needs an existing .py script file")


def run_terminal(command: str) -> dict:
    """Run one allowlisted detection command. Returns stdout/stderr/returncode."""
    try:
        argv = shlex.split(command)
    except ValueError as e:
        return {"error": f"cannot parse command: {e}", "returncode": None}
    if not argv:
        return {"error": "empty command", "returncode": None}
    prog = argv[0]
    if prog not in ALLOWED:
        return {"error": f"{prog} is not an allowed terminal command", "returncode": None}
    for arg in argv[1:]:
        if arg in DENIED_FLAGS or any(arg.startswith(f + "=") for f in DENIED_FLAGS):
            return {"error": f"flag {arg} is not allowed", "returncode": None}
    if prog == "openssl":
        if argv[1:2] != ["s_client"]:
            return {"error": "openssl is limited to s_client", "returncode": None}
    try:
        if prog == "curl":
            for arg in argv[1:]:
                hit = (arg in CURL_DENIED_FLAGS
                       or any(arg.startswith(f + "=") for f in CURL_DENIED_FLAGS)
                       or (arg.startswith("-x") and not arg.startswith("-X")))
                if hit:
                    return {"error": f"flag {arg} is not allowed",
                            "returncode": None}
            _check_curl_urls(argv)
        elif prog == "dig":
            if any(a in ("-f", "-k", "-y") for a in argv[1:]):
                return {"error": "dig file/TSIG flags are not allowed",
                        "returncode": None}
            _check_dig_resolvers(argv)
            _authorize_targets(_dig_targets(argv))
        elif prog == "nslookup":
            ps = _positionals(argv)
            if ps:
                _authorize_target_value(ps[0])
            if len(ps) > 1:
                _check_resolver(ps[1])
        elif prog == "host":
            ps = _positionals(argv, ("-t", "-c", "-N", "-R", "-W", "-m"))
            if ps:
                _authorize_target_value(ps[0])
            if len(ps) > 1:
                _check_resolver(ps[1])
        elif prog == "whois":
            for i, arg in enumerate(argv[:-1]):
                if arg == "-h":
                    _check_resolver(argv[i + 1])
                elif arg.startswith("-h") and len(arg) > 2:
                    _check_resolver(arg[2:])
            ps = _positionals(argv, ("-h", "-p", "-t", "-T", "-i"))
            if ps:
                _authorize_target_value(ps[-1])
        elif prog == "openssl":
            _check_openssl_proxies(argv)
            _authorize_targets(_openssl_targets(argv))
        elif prog == "python3":
            _check_python_script(argv)
    except SSRFBlocked as e:
        return {"error": f"SSRF blocked: {e}", "returncode": None}
    except PermissionError as e:
        return {"error": f"not authorized: {e}", "returncode": None}
    argv = argv + (["-brief"] if prog == "openssl" else [])
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT,
                           stdin=subprocess.DEVNULL)
        out = (p.stdout or "")[:MAX_OUTPUT]
        err = (p.stderr or "")[:MAX_OUTPUT]
        return {"stdout": out, "stderr": err, "returncode": p.returncode}
    except subprocess.TimeoutExpired:
        return {"error": "command timed out", "returncode": None}
    except Exception as e:
        return {"error": str(e)[:300], "returncode": None}
