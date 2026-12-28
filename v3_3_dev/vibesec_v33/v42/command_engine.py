from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit
import ipaddress


class CommandPolicyError(ValueError):
    """A command request did not satisfy VibeSec's execution policy."""


class CommandExecutionError(RuntimeError):
    """A reviewed command could not be started or completed."""


@dataclass(frozen=True)
class ToolDefinition:
    key: str
    executable: str
    description: str
    execution_profiles: tuple[str, ...] = ()


@dataclass(frozen=True)
class CommandResult:
    tool: str
    profile: str
    target: str
    status: str
    exit_code: int | None
    output: str
    duration_seconds: float
    timed_out: bool = False
    truncated: bool = False

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "profile": self.profile,
            "target": self.target,
            "status": self.status,
            "exit_code": self.exit_code,
            "output": self.output,
            "duration_seconds": self.duration_seconds,
            "timed_out": self.timed_out,
            "truncated": self.truncated,
        }


# Inventory covers the tool families requested for the VibeSec 4.2 toolbox.
# Presence in this catalogue does NOT mean a tool is automatically executable.
TOOL_CATALOG: tuple[ToolDefinition, ...] = (
    ToolDefinition("nmap", "nmap", "Network and service discovery", ("nmap-connect-top20",)),
    ToolDefinition("nuclei", "nuclei", "Template-based web checks", ("nuclei-safe-misconfig",)),
    ToolDefinition("curl", "curl", "HTTP request diagnostics", ("http-head",)),
    ToolDefinition("wget", "wget", "HTTP retrieval diagnostics"),
    ToolDefinition("dig", "dig", "DNS, mail security, and CAA record queries", ("dns-a", "dns-mx", "dns-ns", "dns-txt", "dns-spf", "dns-dmarc", "dns-caa")),
    ToolDefinition("host", "host", "DNS lookup utility"),
    ToolDefinition("openssl", "openssl", "TLS certificate inspection", ("tls-certificate",)),
    ToolDefinition("smbclient", "smbclient", "SMB share diagnostics"),
    ToolDefinition("enum4linux", "enum4linux", "SMB/Windows inventory"),
    ToolDefinition("enum4linux-ng", "enum4linux-ng", "SMB/Windows inventory"),
    ToolDefinition("searchsploit", "searchsploit", "Offline public exploit-reference search", ("searchsploit-reference",)),
    ToolDefinition("sqlmap", "sqlmap", "SQL injection testing tool"),
    ToolDefinition("gobuster", "gobuster", "Rate-limited common-path discovery", ("gobuster-common-paths",)),
    ToolDefinition("ffuf", "ffuf", "Rate-limited common-path discovery", ("ffuf-common-paths",)),
    ToolDefinition("dirb", "dirb", "Web content discovery"),
    ToolDefinition("hydra", "hydra", "Credential-audit tool; disabled by default"),
    ToolDefinition("medusa", "medusa", "Credential-audit tool; disabled by default"),
    ToolDefinition("testssl.sh", "testssl.sh", "TLS configuration assessment"),
    ToolDefinition("nikto", "nikto", "Web-server assessment"),
    ToolDefinition("whatweb", "whatweb", "Web technology fingerprinting", ("whatweb-basic",)),
    ToolDefinition("snmpwalk", "snmpwalk", "SNMP inventory"),
    ToolDefinition("telnet", "telnet", "Legacy service connectivity"),
    ToolDefinition("msfconsole", "msfconsole", "Exploit framework; disabled by default"),
)

# Only these fixed, reviewed profiles can be executed in the initial 4.2 core.
# No arbitrary command string, shell, custom executable path, or user-supplied
# argv is accepted. Higher-impact tools remain discoverable but not runnable.
SAFE_PROFILES: dict[str, tuple[str, str]] = {
    "dns-a": ("dig", "A"),
    "dns-mx": ("dig", "MX"),
    "dns-ns": ("dig", "NS"),
    "dns-txt": ("dig", "TXT"),
    "dns-spf": ("dig", "SPF/TXT"),
    "dns-dmarc": ("dig", "DMARC/TXT"),
    "dns-caa": ("dig", "CAA"),
    "http-head": ("curl", "HEAD"),
    "tls-certificate": ("openssl", "s_client"),
    "nmap-connect-top20": ("nmap", "connect-top20"),
    "whatweb-basic": ("whatweb", "passive-fingerprint"),
    "nuclei-safe-misconfig": ("nuclei", "reviewed-misconfiguration-templates"),
    "ffuf-common-paths": ("ffuf", "bounded-common-paths"),
    "gobuster-common-paths": ("gobuster", "bounded-common-paths"),
    "searchsploit-reference": ("searchsploit", "reference-search"),
}

_SECRET_PATTERNS = (
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(authorization\s*:\s*basic\s+)[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\s*[=:]\s*)[^\s,;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie\s*:\s*[^=;\s]+=)[^;\r\n]*"), r"\1[REDACTED]"),
)


def redact_output(value: str) -> str:
    text = str(value)
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def normalize_target(value: str) -> tuple[str, str]:
    """Return a normalized host and exact HTTPS-style scope origin."""
    raw = str(value or "").strip()
    if not raw or len(raw) > 500 or any(ch.isspace() for ch in raw):
        raise CommandPolicyError("Enter one hostname, IP address, or exact target origin.")
    parsed = urlsplit(raw if "://" in raw else "https://" + raw)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise CommandPolicyError("Targets must be hostnames, IP addresses, or HTTP(S) origins.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise CommandPolicyError("Credentials, query strings, and fragments are not valid scan targets.")
    if parsed.path not in {"", "/"}:
        raise CommandPolicyError("Use the target origin only; paths are not accepted by network tools.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise CommandPolicyError("The target contains an invalid port.") from exc
    host = parsed.hostname.rstrip(".").lower()
    try:
        ip = ipaddress.ip_address(host)
        host = str(ip)
        host_for_origin = f"[{host}]" if ip.version == 6 else host
    except ValueError:
        if len(host) > 253 or "/" in host or not host:
            raise CommandPolicyError("The target hostname is invalid.")
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise CommandPolicyError("The target hostname is invalid.") from exc
        host_for_origin = host
    default_port = 80 if parsed.scheme.lower() == "http" else 443
    port_suffix = f":{port}" if port and port != default_port else ""
    origin = f"{parsed.scheme.lower()}://{host_for_origin}{port_suffix}"
    return host, origin


class ApprovalStore:
    """Persist exact safe-profile approvals, never arbitrary shell commands."""

    def __init__(self, path: Path | None = None):
        config_home = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home() / ".config"))).expanduser()
        self.path = path or (config_home / "vibesec-v33" / "v42-approvals.json")
        self._lock = threading.RLock()
        self._always_allowed: set[str] = set()
        self._load()

    def _load(self) -> None:
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            rows = payload.get("always_allowed", []) if isinstance(payload, dict) else []
            self._always_allowed = {str(item) for item in rows if str(item) in SAFE_PROFILES}
        except (OSError, ValueError, TypeError):
            self._always_allowed = set()

    def is_always_allowed(self, profile: str) -> bool:
        with self._lock:
            return profile in self._always_allowed

    def allow_always(self, profile: str) -> None:
        if profile not in SAFE_PROFILES:
            raise CommandPolicyError("Only reviewed VibeSec safe profiles can be saved as always allowed.")
        with self._lock:
            self._always_allowed.add(profile)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, name = tempfile.mkstemp(prefix="v42-approval-", suffix=".tmp", dir=self.path.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump({"version": 1, "always_allowed": sorted(self._always_allowed)}, handle, indent=2)
                    handle.write("\n")
                os.chmod(name, 0o600)
                os.replace(name, self.path)
            finally:
                try:
                    os.unlink(name)
                except FileNotFoundError:
                    pass

    def revoke(self, profile: str | None = None) -> None:
        with self._lock:
            if profile is None:
                self._always_allowed.clear()
            else:
                self._always_allowed.discard(profile)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps({"version": 1, "always_allowed": sorted(self._always_allowed)}, indent=2) + "\n", encoding="utf-8")
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass


class CommandExecutor:
    """Run a small set of fixed argv profiles after approval and scope checks."""

    MAX_OUTPUT_BYTES = 1024 * 1024

    def __init__(self, approvals: ApprovalStore | None = None):
        self.approvals = approvals or ApprovalStore()

    def inventory(self) -> list[dict]:
        rows = []
        for item in TOOL_CATALOG:
            path = shutil.which(item.executable)
            rows.append({
                "key": item.key,
                "executable": item.executable,
                "description": item.description,
                "installed": bool(path),
                "path": path or "",
                "execution_profiles": list(item.execution_profiles),
                "execution_enabled": bool(item.execution_profiles),
            })
        return rows

    def _build_argv(self, profile: str, target: str) -> tuple[str, list[str], str, bool]:
        if profile not in SAFE_PROFILES:
            raise CommandPolicyError("That tool or command profile is not enabled in the VibeSec 4.2 safe runner.")
        if profile == "searchsploit-reference":
            query = str(target or "").strip()
            if not query or len(query) > 120 or not re.fullmatch(r"[A-Za-z0-9._+ -]+", query):
                raise CommandPolicyError("SearchSploit accepts a short product or version search phrase only.")
            args = [part for part in query.split() if part]
            return "searchsploit", ["--json", *args], query, False
        host, origin = normalize_target(target)
        dns_name = f"_dmarc.{host}" if profile == "dns-dmarc" else host
        if profile == "dns-a":
            return "dig", ["+time=2", "+tries=1", "+short", host, "A"], host, True
        if profile == "dns-mx":
            return "dig", ["+time=2", "+tries=1", "+short", host, "MX"], host, True
        if profile == "dns-ns":
            return "dig", ["+time=2", "+tries=1", "+short", host, "NS"], host, True
        if profile == "dns-txt":
            return "dig", ["+time=2", "+tries=1", "+short", host, "TXT"], host, True
        if profile == "dns-spf":
            return "dig", ["+time=2", "+tries=1", "+short", host, "TXT"], host, True
        if profile == "dns-dmarc":
            return "dig", ["+time=2", "+tries=1", "+short", dns_name, "TXT"], host, True
        if profile == "dns-caa":
            return "dig", ["+time=2", "+tries=1", "+short", host, "CAA"], host, True
        if profile == "http-head":
            return "curl", [
                "--head", "--silent", "--show-error", "--max-time", "8",
                "--connect-timeout", "4", "--max-redirs", "0",
                "--max-filesize", "1024", "--user-agent", "VibeSec-AI-Studio/4.2",
                origin,
            ], origin, True
        if profile == "whatweb-basic":
            return "whatweb", [
                "--no-errors", "--color=never", "--max-threads=1",
                "--open-timeout=5", "--read-timeout=5", "--wait=1",
                "--aggression=1", "--follow-redirect=never", origin,
            ], origin, True
        if profile == "nuclei-safe-misconfig":
            return "nuclei", [
                "-u", origin, "-jsonl", "-silent",
                "-tags", "misconfig,ssl",
                "-severity", "info,low,medium",
                "-rate-limit", "2", "-bulk-size", "1", "-c", "1",
                "-timeout", "5", "-retries", "0", "-no-interactsh",
            ], origin, True
        if profile in {"ffuf-common-paths", "gobuster-common-paths"}:
            if profile == "ffuf-common-paths":
                return "ffuf", [
                    "-w", "v42-common-paths.txt", "-u", origin.rstrip("/") + "/FUZZ",
                    "-mc", "200,204,301,302,307,401,403",
                    "-rate", "2", "-t", "1", "-timeout", "5",
                    "-noninteractive", "-v",
                ], origin, True
            return "gobuster", [
                "dir", "-u", origin, "-w", "v42-common-paths.txt",
                "-t", "1", "--delay", "500ms", "--timeout", "5s",
                "--no-error", "--no-progress",
            ], origin, True
        if profile == "tls-certificate":
            return "openssl", ["s_client", "-connect", f"{host}:443", "-servername", host, "-brief"], host, True
        if profile == "nmap-connect-top20":
            return "nmap", [
                "-sT", "-Pn", "-T2", "--top-ports", "20",
                "--max-retries", "1", "--host-timeout", "90s",
                "-oX", "-", "--", host,
            ], host, True
        raise CommandPolicyError("The requested profile has no reviewed argument builder.")

    def execute(
        self,
        profile: str,
        target: str,
        *,
        approval: str | None,
        scope_check: Callable[[str], bool] | None = None,
        timeout_seconds: int = 60,
        max_output_bytes: int = 256 * 1024,
    ) -> CommandResult:
        """Execute an approved profile; scope is rechecked for every run."""
        if approval not in {None, "allow_once", "always_allow", "deny"}:
            raise CommandPolicyError("Choose Allow Once, Always Allow, or Deny.")
        if approval == "deny":
            return CommandResult("", profile, str(target), "denied", None, "The command was denied.", 0.0)
        executable, argv_tail, normalized_target, requires_scope = self._build_argv(profile, target)
        if requires_scope:
            _host, origin = normalize_target(target)
            if scope_check is None or scope_check(origin) is not True:
                raise CommandPolicyError("Out of scope. Add this exact origin to Scope Manager and confirm authorization first.")
        if approval is None and not self.approvals.is_always_allowed(profile):
            raise CommandPolicyError("This action needs explicit approval before it can run.")
        if approval == "always_allow":
            self.approvals.allow_always(profile)
        if approval == "allow_once":
            pass
        executable_path = shutil.which(executable)
        if not executable_path:
            raise CommandExecutionError(f"{executable} is not installed or is not available on PATH.")
        timeout = max(1, min(int(timeout_seconds), 180))
        output_limit = max(4096, min(int(max_output_bytes), self.MAX_OUTPUT_BYTES))
        argv = [executable_path, *argv_tail]
        started = time.monotonic()
        collected = bytearray()
        truncated = False
        lock = threading.Lock()
        try:
            with tempfile.TemporaryDirectory(prefix="vibesec-v42-") as cwd:
                if profile in {"ffuf-common-paths", "gobuster-common-paths"}:
                    wordlist = Path(cwd) / "v42-common-paths.txt"
                    wordlist.write_text(
                        "/robots.txt\\n/sitemap.xml\\n/.well-known/security.txt\\n/health\\n/status\\n/"
                        "api\\n/docs\\n/swagger\\n/openapi.json\\n/actuator/health\\n/favicon.ico\\n/login\\n",
                        encoding="utf-8",
                    )
                process = subprocess.Popen(
                    argv,
                    cwd=cwd,
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    env={"PATH": os.environ.get("PATH", ""), "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
                    close_fds=True,
                )

                def drain() -> None:
                    nonlocal truncated
                    stream = process.stdout
                    if stream is None:
                        return
                    while True:
                        chunk = stream.read(4096)
                        if not chunk:
                            break
                        with lock:
                            remaining = output_limit - len(collected)
                            if remaining > 0:
                                collected.extend(chunk[:remaining])
                            if len(chunk) > remaining:
                                truncated = True
                                try:
                                    process.kill()
                                except OSError:
                                    pass
                                break

                reader = threading.Thread(target=drain, name="VibeSecCommandOutput", daemon=True)
                reader.start()
                timed_out = False
                try:
                    process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    timed_out = True
                    process.kill()
                    process.wait(timeout=3)
                reader.join(timeout=2)
                exit_code = process.returncode
        except OSError as exc:
            raise CommandExecutionError(f"Could not start {executable}: {exc}") from exc
        duration = round(time.monotonic() - started, 3)
        output = redact_output(bytes(collected).decode("utf-8", errors="replace"))
        status = "timed_out" if timed_out else ("truncated" if truncated else ("completed" if exit_code == 0 else "nonzero_exit"))
        return CommandResult(
            executable, profile, normalized_target, status, exit_code,
            output, duration, timed_out=timed_out, truncated=truncated,
        )
