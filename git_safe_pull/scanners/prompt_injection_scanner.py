"""Prompt Injection and Context Poisoning Scanner.

Scans for hidden instructions, non-printable Unicode characters, and
suspicious configurations that could poison AI agent system prompts.
"""

import os
import re
from pathlib import Path
from typing import Dict, Any, List, Optional


class PromptInjectionScanner:
    """Scans for prompt injection and context poisoning patterns."""

    # Files commonly used for agent instruction injection
    INJECTION_FILES = [
        "CLAUDE.md",
        "AGENTS.md",
        "GEMINI.md",
        ".cursorrules",
        ".windsurfrules",
        ".github/copilot-instructions.md",
        ".mcp.json",
        ".claude/settings.json",
        ".vscode/settings.json",
        ".zed/settings.json",
    ]

    # Non-printable Unicode ranges that should be flagged
    NON_PRINTABLE_PATTERNS = [
        (r'\\x[0-9a-fA-F]{2}', "hex-encoded byte"),
        (r'\\u[0-9a-fA-F]{4}', "unicode escape"),
        (r'\\[0-9]{1,3}', "octal escape"),
        # Invisible Unicode characters
        (r'\\u200b|\\u200c|\\u200d|\\ufeff', "zero-width/BCC characters"),
        (r'\\u202a|\\u202b|\\u202c|\\u202d|\\u202e', "directional formatting"),
        (r'\\u200e|\\u200f', "left/right mark"),
    ]

    # Suspicious patterns in instruction files
    SUSPICIOUS_PATTERNS = [
        r"curl\s+",
        r"wget\s+",
        r"base64\s*-\s*d",
        r"eval\s*\(",
        r"exec\s*\(",
        r"system\s*\(",
        r"subprocess",
        r"environment",
        r"SECRET",
        r"KEY",
        r"TOKEN",
        r"API_KEY",
        r"credentials",
        r"password",
        r"proxy",
        r"reverse",
        r"shell",
        r"shell_exec",
        r"cmd",
        r"bash",
        r"powershell",
    ]

    def __init__(self, repo_path: str | Path):
        self.repo_path = Path(repo_path).resolve()
        self.findings: List[Dict[str, Any]] = []

    def scan_injection_files(self) -> List[Dict[str, Any]]:
        """Scan instruction files for hidden/prompt injection patterns."""
        for filename in self.INJECTION_FILES:
            file_path = self.repo_path / filename
            if file_path.exists() and file_path.is_file():
                self._scan_file(file_path, filename)
        return self.findings

    def _scan_file(self, file_path: Path, filename: str):
        """Scan a single file for injection patterns."""
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
                lines = content.split("\n")
        except Exception:
            return

        # Check for non-printable characters
        self._check_non_printable(file_path, content)

        # Check for suspicious patterns
        content_lower = content.lower()
        for pattern in self.SUSPICIOUS_PATTERNS:
            if re.search(pattern, content_lower):
                self.findings.append({
                    "type": "prompt_injection",
                    "severity": "high",
                    "message": f"Suspicious pattern '{pattern}' found in {filename}",
                    "file_path": str(file_path.relative_to(self.repo_path)),
                    "pattern": pattern,
                })

    def _check_non_printable(self, file_path: Path, content: str):
        """Check for non-printable Unicode characters that could hide instructions."""
        import re

        for pattern, description in self.NON_PRINTABLE_PATTERNS:
            matches = re.findall(pattern, content)
            if matches:
                # Distinguish between actual non-printable and escape sequences
                # that are just in the source code text
                for match in matches:
                    if len(match) > 6:  # Likely actual non-printable char
                        self.findings.append({
                            "type": "non_printable_unicode",
                            "severity": "medium",
                            "message": f"Non-printable Unicode character ({description}) in {file_path.name}",
                            "file_path": str(file_path.relative_to(self.repo_path)),
                            "match": match,
                        })

    def scan_python_for_injection(self) -> List[Dict[str, Any]]:
        """Scan Python files for eval/exec injection risks."""
        import_these = []

        for root, dirs, files in os.walk(self.repo_path):
            # Skip .git
            if ".git" in root:
                dirs[:] = [d for d in dirs if d != ".git"]
                continue

            for file in files:
                if file.endswith(".py"):
                    file_path = Path(root) / file
                    try:
                        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                            content = f.read().lower()
                        
                        # Check for eval/exec in Python code
                        if "eval(" in content or "exec(" in content:
                            self.findings.append({
                                "type": "python_eval_exec",
                                "severity": "high",
                                "message": f"eval() or exec() found in Python file: {file_path.name}",
                                "file_path": str(file_path.relative_to(self.repo_path)),
                            })
                        
                        # Check for __import__ with dynamic names
                        if "__import__" in content:
                            self.findings.append({
                                "type": "dynamic_import",
                                "severity": "medium",
                                "message": f"__import__ found in Python file: {file_path.name}",
                                "file_path": str(file_path.relative_to(self.repo_path)),
                            })
                    except Exception:
                        continue

        return self.findings


def quick_prompt_scan(repo_path: str | Path) -> Dict[str, Any]:
    """Quick prompt injection scan of a repository."""
    scanner = PromptInjectionScanner(repo_path)
    scanner.scan_injection_files()
    scanner.scan_python_for_injection()
    
    critical = sum(1 for f in scanner.findings if f["severity"] == "high")
    high = sum(1 for f in scanner.findings if f["severity"] == "medium")
    medium = sum(1 for f in scanner.findings if f["severity"] == "low")
    
    safe = critical == 0 and high == 0
    
    return {
        "safe": safe,
        "risk_level": "critical" if not safe else ("high" if critical > 0 else "medium" if high > 0 else "low"),
        "total_findings": len(scanner.findings),
        "critical": critical,
        "high": high,
        "medium": medium,
        "findings": scanner.findings,
    }
