"""Git Configuration Security Scanner.

Scans for dangerous Git configuration that could enable code execution
in untrusted workspaces, based on OWASP findings about Git attack vectors.
"""

import os
import re
from pathlib import Path
from typing import Dict, Any, List, Optional


class GitConfigScanner:
    """Scans Git configuration for dangerous settings that could enable code execution."""

    def __init__(self, repo_path: str | Path):
        self.repo_path = Path(repo_path).resolve()
        self.findings: List[Dict[str, Any]] = []

    def scan_git_config(self) -> List[Dict[str, Any]]:
        """Scan .git/config for dangerous Git settings."""
        gitconfig = self.repo_path / ".git" / "config"
        if not gitconfig.exists():
            return self.findings

        try:
            with open(gitconfig, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception:
            return self.findings

        self._check_dangerous_config(content)

        # Also check for submodule configurations
        self._check_submodule_config(content)

        return self.findings

    def _check_dangerous_config(self, content: str):
        """Check for dangerous Git configuration settings."""
        content_lower = content.lower()

        # OWASP: These options can cause Git to execute arbitrary programs
        dangerous_options = [
            # core.fsmonitor - runs a command to speed up index refresh
            ("core.fsmonitor", "fsmonitor command executes external program"),
            # diff.external - external diff command
            ("diff.external", "diff.external command executes external program"),
            # diff.<driver>.textconv - text conversion command
            ("diff.*.textconv", "diff textconv command executes external program"),
            # diff.<driver>.binary - binary diff command
            ("diff.*.binary", "diff binary command executes external program"),
            # filter.<name>.clean - clean filter runs on checkout
            ("filter.*.clean", "clean filter command executes external program"),
            # filter.<name>.smudge - smudge filter runs on checkout
            ("filter.*.smudge", "smudge filter command executes external program"),
            # filter.<name>.process - process filter runs in either direction
            ("filter.*.process", "process filter command executes external program"),
            # log.showSignature with gpg.program
            ("log.showSignature", "GPG signature verification runs external program"),
            # gpg.program - GPG program path
            ("gpg.program", "GPG program path configuration"),
            # gpg.<format>.program - GPG format program
            ("gpg.*.program", "GPG format program path configuration"),
            # core.sshCommand - SSH command
            ("core.sshCommand", "SSH command execution"),
            # core.pager - pager program
            ("core.pager", "Pager program execution"),
            # core.editor - editor command
            ("core.editor", "Editor command execution"),
        ]

        for option_pattern, description in dangerous_options:
            if re.search(option_pattern, content, re.IGNORECASE):
                # Get the actual value if possible
                value_match = re.search(
                    rf'^\s*{re.escape(option_pattern.split(".")[0])}\s*=\s*(.+)$',
                    content,
                    re.IGNORECASE | re.MULTILINE,
                )
                value = value_match.group(1).strip() if value_match else "configured"

                self.findings.append({
                    "type": "dangerous_git_config",
                    "severity": "high",
                    "message": f"Dangerous Git config: {option_pattern} ({description})",
                    "file_path": ".git/config",
                    "option": option_pattern,
                    "value": value,
                })

        # OWASP: safe.bareRepository should be explicit
        if re.search(r'safe\.bareRepository\s*=\s*true', content, re.IGNORECASE):
            self.findings.append({
                "type": "bare_repository_enabled",
                "severity": "critical",
                "message": "safe.bareRepository=true enables bare repository attacks",
                "file_path": ".git/config",
                "option": "safe.bareRepository",
            })

        if not re.search(r'safe\.bareRepository\s*=', content, re.IGNORECASE):
            self.findings.append({
                "type": "bare_repository_not_set",
                "severity": "medium",
                "message": "safe.bareRepository not explicitly set - default may allow attacks",
                "file_path": ".git/config",
                "option": "safe.bareRepository",
            })

    def _check_submodule_config(self, content: str):
        """Check submodule-related configurations for risks."""
        # Check for recursive submodule initialization risks
        if re.search(r'\[submodule', content, re.IGNORECASE):
            self.findings.append({
                "type": "submodule_configuration",
                "severity": "medium",
                "message": "Submodule configuration detected - inspect before recursive clone",
                "file_path": ".git/config",
            })

    def scan_gitattributes(self) -> List[Dict[str, Any]]:
        """Scan .gitattributes for dangerous filter configurations."""
        gitattributes = self.repo_path / ".gitattributes"
        if not gitattributes.exists():
            return self.findings

        try:
            with open(gitattributes, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception:
            return self.findings

        # Check for filter selections
        if "filter" in content.lower():
            # Extract filter names
            filters = re.findall(r'filter\s*=\s*(\S+)', content, re.IGNORECASE)
            for filter_name in filters:
                self.findings.append({
                    "type": "gitattributes_filter",
                    "severity": "medium",
                    "message": f"Git attribute filter detected: {filter_name}",
                    "file_path": ".gitattributes",
                })

        # Check for attributes that might trigger execution
        attr_names = re.findall(r'^\S+\s+\S+', content, re.MULTILINE)
        dangerous_attrs = ["text", "export", "binary", "linguist-generated"]
        for attr in attr_names:
            parts = attr.split()
            if len(parts) >= 2 and parts[1].lower() in dangerous_attrs:
                self.findings.append({
                    "type": "gitattributes_dangerous",
                    "severity": "low",
                    "message": f"Potentially dangerous git attribute: {parts[1]}",
                    "file_path": ".gitattributes",
                })

        return self.findings

    def scan_gitmodules(self) -> List[Dict[str, Any]]:
        """Scan .gitmodules for malicious submodule configurations."""
        gitmodules = self.repo_path / ".gitmodules"
        if not gitmodules.exists():
            return self.findings

        try:
            with open(gitmodules, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception:
            return self.findings

        findings = []

        # Check for suspicious URLs in submodules
        suspicious_tlds = [".xyz", ".top", ".club", ".gq", ".tk", ".ml", ".cyou", ".website"]
        for tld in suspicious_tlds:
            if tld.lower() in content.lower():
                findings.append({
                    "type": "suspicious_submodule_tld",
                    "severity": "high",
                    "message": f"Submodule points to suspicious TLD: {tld}",
                    "file_path": ".gitmodules",
                })
                break  # Only report once per scan

        # Check for empty or placeholder URLs
        url_pattern = re.findall(r'url\s*=\s*(.+)', content, re.IGNORECASE)
        for url in url_pattern:
            url_stripped = url.strip().rstrip('",')
            if not url_stripped or url_stripped == "https://":
                findings.append({
                    "type": "empty_submodule_url",
                    "severity": "high",
                    "message": "Submodule has empty or placeholder URL",
                    "file_path": ".gitmodules",
                })

        self.findings.extend(findings)
        return findings

    def quick_scan(self) -> Dict[str, Any]:
        """Quick Git config security scan."""
        self.scan_git_config()
        self.scan_gitattributes()
        self.scan_gitmodules()

        critical = sum(1 for f in self.findings if f["severity"] in ("critical", "high"))
        high = sum(1 for f in self.findings if f["severity"] == "high")
        medium = sum(1 for f in self.findings if f["severity"] == "medium")

        safe = critical == 0 and high == 0

        return {
            "safe": safe,
            "risk_level": "critical" if not safe and critical > 0 else ("high" if critical > 0 else "medium" if high > 0 else "low"),
            "total_findings": len(self.findings),
            "critical": critical,
            "high": high,
            "medium": medium,
            "findings": self.findings,
        }
