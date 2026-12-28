"""Git Submodule Security Scanner.

Scans for malicious git submodules that could execute arbitrary code
when cloning with --recurse-submodules.
"""

import os
import re
from pathlib import Path
from typing import Dict, Any, List, Optional


class GitSubmoduleScanner:
    """Scans git repositories for malicious submodule configurations."""

    def __init__(self, repo_path: str | Path):
        self.repo_path = Path(repo_path).resolve()
        self.findings: List[Dict[str, Any]] = []

    def scan_submodules(self) -> List[Dict[str, Any]]:
        """Scan for git submodule configurations."""
        gitmodules = self.repo_path / ".gitmodules"
        
        if not gitmodules.exists():
            return self.findings
        
        try:
            with open(gitmodules, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception:
            return self.findings
        
        # Parse submodule entries
        # Format: [submodule "name"]
        #       path = path
        #       url = url
        submodules = re.findall(
            r'\[submodule "(?P<name>[^"]+)"\]\s+'
            r'(?:path = (?P<path>[^\n]+)\s+)?'
            r'url = (?P<url>[^\n]+)',
            content,
            re.MULTILINE,
        )
        
        for name, path, url in submodules:
            # Check for suspicious URL patterns
            url_lower = url.lower()
            
            # Suspicious TLDs
            suspicious_tlds = [".xyz", ".top", ".club", ".gq", ".tk", ".ml", ".cyou", ".website"]
            for tld in suspicious_tlds:
                if url_lower.endswith(tld):
                    self.findings.append({
                        "type": "suspicious_submodule_tld",
                        "severity": "high",
                        "message": f"Submodule '{name}' has suspicious TLD: {url}",
                        "file_path": ".gitmodules",
                        "submodule": name,
                        "url": url,
                    })
                    break
            
            # Unknown/unusual remote sources (not github.com, gitlab.com, bitbucket.org)
            if all(
                major not in url_lower 
                for major in ["github.com", "gitlab.com", "bitbucket.org"]
            ):
                self.findings.append({
                    "type": "unknown_submodule_source",
                    "severity": "medium",
                    "message": f"Submodule '{name}' from unusual source: {url}",
                    "file_path": ".gitmodules",
                    "submodule": name,
                    "url": url,
                })
            
            # Check for empty or placeholder URLs
            if not url or url == "https://":
                self.findings.append({
                    "type": "empty_submodule_url",
                    "severity": "high",
                    "message": f"Submodule '{name}' has empty/placeholder URL",
                    "file_path": ".gitmodules",
                    "submodule": name,
                    "url": url or "<empty>",
                })
        
        # Also check .git/config for submodule entries
        self._check_git_config_submodules()
        
        return self.findings
    
    def _check_git_config_submodules(self):
        """Check .git/config for submodule entries."""
        gitconfig = self.repo_path / ".git" / "config"
        if not gitconfig.exists():
            return
        
        try:
            with open(gitconfig, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception:
            return
        
        # Look for [submodule "..."] sections
        submodule_sections = re.findall(
            r'\[submodule "(?P<name>[^"]+)"\]',
            content,
        )
        
        for name in submodule_sections:
            # Check if there's a URL associated
            # In git config, submodule entries look like:
            #   [submodule "name"]
            #       url = https://...
            #       active = true
            url_pattern = rf'^\s*url\s*=\s*(?P<url>\S+)'
            url_matches = re.findall(url_pattern, content, re.MULTILINE)
            
            if url_matches:
                url = url_matches[0].lower()
                # Same checks as above
                suspicious_tlds = [".xyz", ".top", ".club", ".gq", ".tk", ".ml"]
                for tld in suspicious_tlds:
                    if url.endswith(tld):
                        self.findings.append({
                            "type": "suspicious_submodule_tld_config",
                            "severity": "high",
                            "message": f"Submodule '{name}' in .git/config has suspicious TLD: {url}",
                            "file_path": ".git/config",
                            "submodule": name,
                            "url": url,
                        })
                        break
    
    def quick_scan(self) -> Dict[str, Any]:
        """Quick submodule security scan."""
        self.scan_submodules()
        
        critical = sum(1 for f in self.findings if f["severity"] in ("critical", "high"))
        high = sum(1 for f in self.findings if f["severity"] == "high")
        medium = sum(1 for f in self.findings if f["severity"] == "medium")
        
        safe = critical == 0
        
        return {
            "safe": safe,
            "risk_level": "critical" if not safe and critical > 0 else ("high" if critical > 0 else "medium" if high > 0 else "low"),
            "total_findings": len(self.findings),
            "critical": critical,
            "high": high,
            "medium": medium,
            "findings": self.findings,
        }
