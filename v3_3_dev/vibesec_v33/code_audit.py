from __future__ import annotations

import argparse
import ast
import json
import os
import re
from collections import Counter
from pathlib import Path


SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".tox", "dist", "build",
    "coverage", ".next", ".nuxt", ".cache", "site-packages",
}
MAX_FILES = 500
MAX_FILE_BYTES = 750_000
MAX_TOTAL_BYTES = 32_000_000
MAX_FINDINGS = 500

_SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)\b(api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd)\b\s*[:=]\s*(['"])([^'"\n]{8,})\2"""
)
_PLACEHOLDERS = (
    "example", "dummy", "placeholder", "changeme", "change_me", "your_",
    "replace_me", "redacted", "not-a-secret", "test-only", "sample",
)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _constant_true(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _finding(rule_id: str, title: str, severity: str, line: int, detail: str, recommendation: str,
             confidence: str = "medium", evidence: dict | None = None) -> dict:
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "line": max(1, int(line or 1)),
        "confidence": confidence,
        "status": "needs_verification",
        "classification": "static_code_observation",
        "description": detail,
        "recommendation": recommendation,
        "evidence": evidence or {},
        "source_excerpt": None,
        "secret_values_redacted": True,
        "requires_manual_verification": True,
    }


def _scan_python(path: Path, text: str) -> list[dict]:
    findings: list[dict] = []
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError as exc:
        return [_finding(
            "python.parse_error", "Python file could not be parsed", "info",
            exc.lineno or 1, "The file contains a syntax error or unsupported syntax, so AST checks were skipped for it.",
            "Fix the syntax issue and rerun the source audit.", "low",
        )]

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)

        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            findings.append(_finding(
                "python.dynamic_execution", "Dynamic code execution call", "medium", node.lineno,
                f"{name} executes dynamically supplied code. Risk depends on whether input can be influenced by an untrusted source.",
                "Avoid evaluating untrusted strings. Prefer a constrained parser, explicit dispatch table, or a narrowly scoped interpreter.",
            ))

        if name in {"os.system", "os.popen"}:
            findings.append(_finding(
                "python.os_shell", "Operating-system shell API", "medium", node.lineno,
                f"{name} invokes a shell command. Concatenated or user-controlled input can create command-injection risk.",
                "Prefer subprocess.run with an argument list and shell=False. Validate inputs and avoid passing untrusted values to commands.",
            ))

        if name.startswith("subprocess."):
            shell_true = any(keyword.arg == "shell" and _constant_true(keyword.value) for keyword in node.keywords)
            if shell_true:
                findings.append(_finding(
                    "python.subprocess_shell_true", "Subprocess uses shell=True", "high", node.lineno,
                    "A subprocess call enables shell parsing. If any command component is untrusted, shell metacharacters may change the executed command.",
                    "Use an argument list with shell=False. If a shell is unavoidable, keep the command constant and pass user input as validated arguments.",
                    "medium",
                ))

        if name in {"pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads"}:
            findings.append(_finding(
                "python.unsafe_deserialization", "Pickle deserialization", "high", node.lineno,
                "Pickle can execute attacker-controlled behavior when loading untrusted data.",
                "Do not unpickle data from users, networks, or untrusted storage. Use JSON or a schema-validated data format instead.",
                "medium",
            ))

        if name in {"yaml.load", "yaml.unsafe_load"}:
            loader = next((keyword.value for keyword in node.keywords if keyword.arg == "Loader"), None)
            safe_loader = isinstance(loader, ast.Attribute) and loader.attr in {"SafeLoader", "CSafeLoader"}
            if name == "yaml.unsafe_load" or not safe_loader:
                findings.append(_finding(
                    "python.unsafe_yaml_load", "YAML loader may construct Python objects", "medium", node.lineno,
                    "The YAML load call does not visibly select a safe loader. The risk depends on whether the YAML document is trusted.",
                    "Use yaml.safe_load or yaml.load with SafeLoader/CSafeLoader for untrusted YAML.",
                ))

        if name == "tempfile.mktemp":
            findings.append(_finding(
                "python.insecure_tempfile", "Insecure temporary filename API", "medium", node.lineno,
                "tempfile.mktemp returns a name without safely creating the file, creating a race window.",
                "Use tempfile.NamedTemporaryFile, TemporaryDirectory, or mkstemp so creation is atomic.",
            ))

        if name in {"ssl._create_unverified_context"}:
            findings.append(_finding(
                "python.tls_verification_disabled", "TLS certificate verification disabled", "high", node.lineno,
                "An unverified SSL context skips normal certificate validation.",
                "Use the default SSL context with certificate verification enabled. For a private CA, install or specify the trusted CA bundle.",
            ))

        if name in {"requests.get", "requests.post", "requests.put", "requests.patch", "requests.delete",
                    "httpx.get", "httpx.post", "httpx.put", "httpx.patch", "httpx.delete"}:
            verify = next((keyword.value for keyword in node.keywords if keyword.arg == "verify"), None)
            if isinstance(verify, ast.Constant) and verify.value is False:
                findings.append(_finding(
                    "python.http_tls_verify_false", "HTTP client disables TLS verification", "high", node.lineno,
                    "The HTTP client call explicitly disables TLS certificate verification.",
                    "Remove verify=False. Configure a trusted certificate authority bundle for test certificates instead.",
                ))

    return findings


def _scan_javascript(path: Path, text: str) -> list[dict]:
    findings: list[dict] = []
    patterns = (
        (re.compile(r"\beval\s*\("), "javascript.eval", "Dynamic JavaScript evaluation", "medium",
         "eval executes a string as code. Risk depends on whether the string can contain untrusted data.",
         "Avoid eval. Use JSON.parse for JSON and explicit functions or a constrained parser for supported operations."),
        (re.compile(r"\bnew\s+Function\s*\("), "javascript.function_constructor", "Dynamic Function constructor", "medium",
         "The Function constructor compiles a string into executable JavaScript.",
         "Avoid compiling dynamic strings. Use predefined functions and validate structured input."),
        (re.compile(r"\b(?:innerHTML|outerHTML)\s*="), "javascript.dom_html_sink", "DOM HTML injection sink", "medium",
         "An HTML-string assignment can interpret markup. It becomes an injection risk when its value includes untrusted data.",
         "Prefer textContent for text. If HTML is required, use a well-maintained sanitizer and a context-appropriate allowlist."),
        (re.compile(r"\bdocument\.write\s*\("), "javascript.document_write", "document.write usage", "low",
         "document.write can insert markup into the active document and is difficult to reason about with untrusted data.",
         "Prefer DOM creation APIs and textContent. Sanitize any intentionally inserted markup."),
    )
    lines = text.splitlines()
    for line_no, line in enumerate(lines, 1):
        for pattern, rule_id, title, severity, detail, recommendation in patterns:
            if pattern.search(line):
                findings.append(_finding(rule_id, title, severity, line_no, detail, recommendation, "low"))
    return findings


def scan_directory(root: str | Path) -> dict:
    base = Path(root).expanduser().resolve()
    if not base.exists() or not base.is_dir():
        raise ValueError("Choose an existing local source directory.")
    findings: list[dict] = []
    files_scanned = 0
    bytes_scanned = 0
    skipped_large = 0
    truncated = False

    for current, directories, filenames in os.walk(base, topdown=True, followlinks=False):
        current_path = Path(current)
        directories[:] = [
            name for name in directories
            if name not in SKIP_DIRS and not (current_path / name).is_symlink()
        ]
        for filename in filenames:
            path = current_path / filename
            if path.is_symlink() or path.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            if files_scanned >= MAX_FILES or bytes_scanned >= MAX_TOTAL_BYTES:
                truncated = True
                break
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if size > MAX_FILE_BYTES:
                skipped_large += 1
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            encoded_size = len(text.encode("utf-8", errors="replace"))
            if bytes_scanned + encoded_size > MAX_TOTAL_BYTES:
                truncated = True
                break
            files_scanned += 1
            bytes_scanned += encoded_size
            if path.suffix.lower() == ".py":
                found = _scan_python(path, text)
            else:
                found = _scan_javascript(path, text)

            for line_no, line in enumerate(text.splitlines(), 1):
                secret_match = _SECRET_ASSIGNMENT.search(line)
                if secret_match:
                    literal = secret_match.group(3).strip()
                    lowered = literal.lower()
                    if len(literal) >= 8 and not any(token in lowered for token in _PLACEHOLDERS):
                        found.append(_finding(
                            "secrets.hardcoded_assignment",
                            "Secret-like literal assignment",
                            "medium",
                            line_no,
                            "A string is assigned to a credential-like field name. The value is intentionally hidden; confirm that it is not a real credential.",
                            "Load credentials from a local secret store or environment variable. Rotate any real credential that has been committed or shared.",
                            "low",
                            {"field_name": secret_match.group(1), "literal_redacted": True, "character_count": len(literal)},
                        ))

            for item in found:
                item["file"] = path.relative_to(base).as_posix()
                if len(findings) < MAX_FINDINGS:
                    findings.append(item)
                else:
                    truncated = True
                    break
        if truncated:
            break

    counts = Counter(item["severity"] for item in findings)
    return {
        "classification": "local_static_source_audit",
        "root": str(base),
        "network_accessed": False,
        "files_modified": 0,
        "source_uploaded": False,
        "files_scanned": files_scanned,
        "bytes_scanned": bytes_scanned,
        "large_files_skipped": skipped_large,
        "results_truncated": truncated,
        "findings": findings,
        "summary": {
            "total_observations": len(findings),
            "by_severity": {key: counts.get(key, 0) for key in ("critical", "high", "medium", "low", "info")},
            "verified_vulnerabilities": 0,
            "requires_manual_verification": len(findings),
            "note": "Local read-only static checks. No source files were changed or uploaded. Findings are review leads, not confirmed vulnerabilities.",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only local Python and JavaScript source audit.")
    parser.add_argument("--path", required=True, help="Local project directory selected by the user.")
    args = parser.parse_args(argv)
    try:
        result = scan_directory(args.path)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
