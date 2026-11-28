"""Built-in static security scanner + dependency checker.

Provides deterministic evidence for the SentinelAgent so the LLM is never
the sole source of truth.
"""

from __future__ import annotations

import re
from typing import Any

_RULES: list[dict[str, Any]] = [
    {
        "id": "PY-CMD-INJECTION",
        "category": "Command Injection",
        "severity": "critical",
        "pattern": re.compile(r"subprocess\.(run|Popen|call)\(.*shell\s*=\s*True", re.DOTALL),
        "message": "subprocess invoked with shell=True, enabling arbitrary command injection.",
        "fix": "Pass an argument list with shell=False and validate/whitelist user inputs.",
    },
    {
        "id": "PY-SQL-INJECTION",
        "category": "SQL Injection",
        "severity": "critical",
        "pattern": re.compile(r"(execute|executemany)\(\s*f?[\"'].*(SELECT|INSERT|UPDATE|DELETE).*(\{|\+\s*\w+)", re.IGNORECASE),
        "message": "Dynamic SQL query constructed via string formatting/concatenation.",
        "fix": "Use parameterized queries (e.g., cursor.execute('... WHERE id = ?', (val,))).",
    },
    {
        "id": "PY-HARDCODED-SECRET",
        "category": "Hardcoded Secret",
        "severity": "high",
        "pattern": re.compile(r"(api_key|secret|password|token)\s*=\s*[\"'][A-Za-z0-9_\-]{12,}[\"']", re.IGNORECASE),
        "message": "Potential hardcoded secret or credential literal detected.",
        "fix": "Load secrets from environment variables or a secret manager.",
    },
    {
        "id": "PY-EVAL-EXEC",
        "category": "Code Injection",
        "severity": "high",
        "pattern": re.compile(r"\b(eval|exec)\s*\("),
        "message": "Use of eval()/exec() can execute untrusted code.",
        "fix": "Replace with ast.literal_eval() or explicit structured parsing.",
    },
    {
        "id": "PY-MISSING-AUTH",
        "category": "Broken Access Control",
        "severity": "high",
        "pattern": re.compile(r"@router\.(get|post|put|delete)\([\"']/api/(admin|export|users)[^\"']*[\"']\)\s*\ndef\s+\w+\((?!.*Depends\()"),
        "message": "Sensitive API endpoint lacks an authentication/authorization dependency.",
        "fix": "Add Depends(require_admin) or appropriate auth dependency to the route.",
    },
]

_VULNERABLE_DEPS: dict[str, dict[str, str]] = {
    "pyyaml": {
        "vulnerable_below": "5.4",
        "cve": "CVE-2020-14343",
        "severity": "critical",
        "summary": "Arbitrary code execution via yaml.load() in PyYAML < 5.4.",
    },
    "requests": {
        "vulnerable_below": "2.31.0",
        "cve": "CVE-2023-32681",
        "severity": "medium",
        "summary": "Unintended leak of Proxy-Authorization headers on redirects.",
    },
}


def scan_source_code(code: str, file_path: str = "<snippet>") -> list[dict[str, Any]]:
    """Run deterministic pattern rules over source code and return line-numbered hits."""
    findings: list[dict[str, Any]] = []
    lines = code.splitlines()

    for rule in _RULES:
        for match in rule["pattern"].finditer(code):
            line_num = code[: match.start()].count("\n") + 1
            snippet = lines[line_num - 1].strip() if 0 < line_num <= len(lines) else ""
            findings.append(
                {
                    "rule_id": rule["id"],
                    "category": rule["category"],
                    "severity": rule["severity"],
                    "file_path": file_path,
                    "line_number": line_num,
                    "snippet": snippet,
                    "message": rule["message"],
                    "recommended_fix": rule["fix"],
                }
            )
    return findings


def inspect_requirements(requirements_text: str) -> list[dict[str, Any]]:
    """Check requirements.txt lines against known vulnerable package versions."""
    alerts: list[dict[str, Any]] = []
    for raw_line in requirements_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "==" in line:
            pkg, ver = [part.strip().lower() for part in line.split("==", 1)]
            if pkg in _VULNERABLE_DEPS:
                info = _VULNERABLE_DEPS[pkg]
                if tuple(int(x) for x in ver.split(".")[:2]) < tuple(
                    int(x) for x in info["vulnerable_below"].split(".")[:2]
                ):
                    alerts.append(
                        {
                            "package": pkg,
                            "installed_version": ver,
                            "fixed_in": info["vulnerable_below"],
                            "cve": info["cve"],
                            "severity": info["severity"],
                            "summary": info["summary"],
                        }
                    )
    return alerts
