"""Repository-level scanner that coordinates multiple security checks.

Combines malware scanning, git metadata analysis, and integration checks
to provide comprehensive pre-pull security assessment.
"""

import os
from pathlib import Path
from typing import Dict, Any, Optional

from .malware_scanner import MalwareScanner, ScanResult


class RepositoryScanner:
    """Comprehensive repository security scanner.
    
    Coordinates multiple scanning layers:
    1. Code content analysis (MalwareScanner)
    2. Git metadata inspection
    3. Remote safety checks
    4. Intent detection (crawler vs legitimate repo)
    """
    
    def __init__(self, repo_path: str | Path, 
                 scan_submodules: bool = True,
                 check_remotes: bool = True):
        self.repo_path = Path(repo_path).resolve()
        self.scan_submodules = scan_submodules
        self.check_remotes = check_remotes
        self.malware_scanner = MalwareScanner(repo_path)
        self.git_integration = None  # Will be lazily initialized
        self._overall_result: Optional[ScanResult] = None
    
    def _get_git_integration(self):
        """Lazily initialize git integration."""
        if self.git_integration is None:
            from .scanners.git_integration import GitIntegration
            self.git_integration = GitIntegration(self.repo_path)
        return self.git_integration
    
    def scan(self) -> ScanResult:
        """Run full repository security scan."""
        self._overall_result = ScanResult()
        
        # Step 1: Basic git validation
        if not self._validate_git_repo():
            return self._overall_result
        
        # Step 2: Run malware/content scanner
        content_result = self.malware_scanner.scan_repository()
        self._overall_result.findings.extend(content_result.findings)
        
        if content_result.risk_level in ("critical", "high"):
            self._overall_result.risk_level = content_result.risk_level
            self._overall_result.safe = False
        
        # Step 3: Git metadata analysis
        git = self._get_git_integration()
        
        # Check last commit for suspicious messages
        commit_info = git.get_last_commit_info()
        self._analyze_commit_message(commit_info)
        
        # Check remote sources
        if self.check_remotes:
            remote_info = git.get_remote_info()
            self._analyze_remote_sources(remote_info)
        
        # Step 4: Intent detection
        if self.malware_scanner.check_crawler_intent():
            self._overall_result.add_finding(
                "crawler_intent",
                "medium",
                "Repository appears to be designed as a crawler/spider",
                risk_level_adjustment="medium"
            )
            self._overall_result.risk_level = "medium"
        
        # Step 5: Code injection check
        if self.malware_scanner.check_code_injection():
            self._overall_result.add_finding(
                "code_injection_risk",
                "high",
                "Potential code injection vulnerabilities detected",
                risk_level_adjustment="high"
            )
            self._overall_result.risk_level = "high"
        
        # Step 6: Generate summary
        self._overall_result._generate_summary()
        
        return self._overall_result
    
    def _validate_git_repo(self) -> bool:
        """Validate that the path is a valid git repository."""
        if not self.repo_path.exists():
            self._overall_result.add_finding(
                "path_not_found",
                "critical",
                f"Repository path does not exist: {self.repo_path}"
            )
            return False
        
        if not (self.repo_path / ".git").exists():
            self._overall_result.add_finding(
                "not_git_repo",
                "critical",
                f"Not a git repository: {self.repo_path}"
            )
            return False
        
        return True
    
    def _analyze_commit_message(self, commit_info: Dict[str, Any]):
        """Analyze commit message for suspicious content."""
        subject = commit_info.get("subject", "")
        full_msg = commit_info.get("full_msg", "")
        
        suspicious_keywords = [
            "wip", "temp", "fix", "hotfix",  # Common but potentially suspicious
            "urgent", " emergency",           # Pressure tactics
            "remove", "delete", "drop",       # Destructive operations
            "bypass", "override", "bypass"    # Security bypass
        ]
        
        text_to_check = (subject + " " + full_msg).lower()
        
        for kw in suspicious_keywords:
            if kw in text_to_check:
                self._overall_result.add_finding(
                    "suspicious_commit",
                    "medium",
                    f"Suspicious commit message keyword: '{kw}'",
                    file_path="git_history"
                )
    
    def _analyze_remote_sources(self, remote_info: Dict[str, Any]):
        """Analyze remote repository sources for safety."""
        for remote in remote_info.get("remotes", []):
            url = remote.get("url", "")
            if not url:
                continue
            
            # Check for suspicious URL patterns
            suspicious_tlds = [".xyz", ".top", ".club", ".gq", ".tk", ".ml"]
            for tld in suspicious_tlds:
                if url.lower().endswith(tld):
                    self._overall_result.add_finding(
                        "suspicious_remote",
                        "medium",
                        f"Remote repository has suspicious TLD: {url}",
                        file_path=f"remote:{url}"
                    )
                    break
            
            # Check for unknown/unusual remotes
            if "github.com" not in url.lower() and "gitlab.com" not in url.lower():
                self._overall_result.add_finding(
                    "unknown_remote",
                    "low",
                    f"Repository from unusual source: {url}",
                    file_path=f"remote:{url}"
                )
    
    def generate_safety_report(self) -> Dict[str, Any]:
        """Generate comprehensive safety report for git operations."""
        git = self._get_git_integration()
        
        report = {
            "repo_path": str(self.repo_path),
            "is_git_repo": (self.repo_path / ".git").exists(),
            "risk_level": self._overall_result.risk_level if self._overall_result else "unknown",
            "is_safe": self._overall_result.safe if self._overall_result else False,
            "findings": self._overall_result.findings if self._overall_result else [],
            "summary": self._overall_result.summary if self._overall_result else "No scan performed",
            "recommendation": self._get_recommendation(),
            "last_commit": git.get_last_commit_info() if git else {},
            "remote_info": git.get_remote_info() if git else {},
        }
        
        return report
    
    def _get_recommendation(self) -> str:
        """Get safety recommendation based on all findings."""
        if not self._overall_result:
            return "No scan performed - cannot determine safety"
        
        if not self._overall_result.safe:
            if self._overall_result.risk_level == "critical":
                return "❌ DO NOT pull this repository. Critical security risks detected."
            elif self._overall_result.risk_level == "high":
                return "❌ Do not pull this repository without thorough code review. High severity issues found."
            elif self._overall_result.risk_level == "medium":
                return "⚠️ Proceed with caution. Review all medium-severity findings before pulling."
            else:
                return "⚠️ Pull with caution. Low-severity issues found. Verify manually."
        
        # Safe but check for crawler intent
        if self.malware_scanner.check_crawler_intent():
            return "✅ Repository appears safe but appears to be a crawler. Verify intended use."
        
        # Safe but check for code injection
        if self.malware_scanner.check_code_injection():
            return "✅ Repository appears safe but has code injection risks. Review before pulling."
        
        return "✅ Repository appears safe to pull. No significant security risks detected."


def scan_repo(repo_path: str | Path, 
              scan_submodules: bool = True,
              check_remotes: bool = True) -> Dict[str, Any]:
    """Convenience function to scan a git repository.
    
    Args:
        repo_path: Path to the git repository
        scan_submodules: Whether to scan git submodules
        check_remotes: Whether to check remote repository sources
    
    Returns:
        Dictionary with safety assessment and findings
    """
    scanner = RepositoryScanner(repo_path, scan_submodules, check_remotes)
    result = scanner.scan()
    return scanner.generate_safety_report()
