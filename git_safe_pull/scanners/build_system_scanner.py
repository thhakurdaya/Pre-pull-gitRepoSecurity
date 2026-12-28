"""Build System and Supply Chain Security Scanner.

Scans for malicious package lifecycle hooks, git hooks, and build-time
traps in package configurations.
"""

import os
import re
import json
from pathlib import Path
from typing import Dict, Any, List, Optional


class BuildSystemScanner:
    """Scans build system configurations for supply chain attacks."""

    def __init__(self, repo_path: str | Path):
        self.repo_path = Path(repo_path).resolve()
        self.findings: List[Dict[str, Any]] = []

    def scan_package_json(self) -> List[Dict[str, Any]]:
        """Scan package.json for malicious lifecycle hooks."""
        pkg_file = self.repo_path / "package.json"
        if not pkg_file.exists():
            return self.findings

        try:
            with open(pkg_file, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
            data = json.loads(content)
        except Exception:
            return self.findings

        # Check lifecycle hooks
        lifecycle = data.get("scripts", {})
        hook_names = ["preinstall", "install", "postinstall", "prepare", "prepack", "prepublish"]
        
        for hook in hook_names:
            if hook in lifecycle:
                script = lifecycle[hook]
                # Check for suspicious commands
                suspicious_keywords = ["curl", "wget", "base64", "eval", "exec", 
                                      "npx", "npm", "shell", "bash", "sh",
                                      "rm -rf", "curl |", "wget |"]
                for kw in suspicious_keywords:
                    if kw.lower() in str(script).lower():
                        self.findings.append({
                            "type": "malicious_lifecycle_hook",
                            "severity": "high",
                            "message": f"Suspicious {hook} lifecycle hook in package.json",
                            "file_path": "package.json",
                            "hook": hook,
                            "script": str(script)[:200],
                        })
                        break

        # Check for altered registry URLs
        if "registries" in data or "registry" in json.dumps(data).lower():
            registry_str = json.dumps(data).lower()
            attacker_tlds = [".xyz", ".top", ".club", ".gq", ".tk", ".ml"]
            for tld in attacker_tlds:
                if tld in registry_str:
                    self.findings.append({
                        "type": "altered_registry_url",
                        "severity": "critical",
                        "message": f"Altered registry URL pointing to suspicious TLD: {tld}",
                        "file_path": "package.json",
                    })
                    break

        return self.findings

    def scan_pyproject_toml(self) -> List[Dict[str, Any]]:
        """Scan pyproject.toml for malicious build configurations."""
        pkg_file = self.repo_path / "pyproject.toml"
        if not pkg_file.exists():
            return self.findings

        try:
            with open(pkg_file, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()
        except Exception:
            return self.findings

        # Check for suspicious build-backend
        if 'build-backend' in content.lower():
            # Look for custom or unusual build backends
            if "malicious" in content.lower() or "attacker" in content.lower():
                self.findings.append({
                    "type": "suspicious_build_backend",
                    "severity": "high",
                    "message": "Suspicious build-backend configuration detected",
                    "file_path": "pyproject.toml",
                })

        # Check for environment variable injection
        if "$" in content or "%" in content:
            self.findings.append({
                "type": "env_injection_risk",
                "severity": "medium",
                "message": "Potential environment variable injection in pyproject.toml",
                "file_path": "pyproject.toml",
            })

        return self.findings

    def scan_github_workflows(self) -> List[Dict[str, Any]]:
        """Scan .github/workflows for malicious CI/CD configurations."""
        workflows_dir = self.repo_path / ".github" / "workflows"
        if not workflows_dir.exists():
            return self.findings

        findings = []
        for workflow_file in workflows_dir.glob("*.yml") + workflows_dir.glob("*.yaml"):
            try:
                with open(workflow_file, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
            except Exception:
                continue

            # Check for suspicious actions
            suspicious_actions = [
                "docker://",
                "bash",
                "sh",
                "powershell",
                "curl",
                "wget",
                "base64",
            ]
            
            content_lower = content.lower()
            for action in suspicious_actions:
                if action in content_lower:
                    findings.append({
                        "type": "suspicious_github_workflow",
                        "severity": "high",
                        "message": f"Suspicious action '{action}' in GitHub Actions workflow: {workflow_file.name}",
                        "file_path": f".github/workflows/{workflow_file.name}",
                    })
                    break  # Only one finding per file
            
            # Check for secrets being printed or echoed
            if "${{" in content or "${content" in content:
                findings.append({
                    "type": "secret_exposure_risk",
                    "severity": "critical",
                    "message": f"Potential secret exposure in GitHub Actions: {workflow_file.name}",
                    "file_path": f".github/workflows/{workflow_file.name}",
                })
            
            # Check for workflow_dispatch with no restrictions
            if "workflow_dispatch" in content_lower:
                findings.append({
                    "type": "unrestricted_workflow_dispatch",
                    "severity": "medium",
                    "message": f"Unrestricted workflow_dispatch in: {workflow_file.name}",
                    "file_path": f".github/workflows/{workflow_file.name}",
                })

            return findings  # Return after first workflow with issues

        return findings

    def scan_git_hooks(self) -> List[Dict[str, Any]]:
        """Scan for dangerous git hook configurations."""
        findings = []

        # Check .husky directory
        husky_dir = self.repo_path / ".husky"
        if husky_dir.exists():
            for husky_file in husky_dir.rglob("*"):
                if husky_file.is_file():
                    try:
                        with open(husky_file, "r", encoding="utf-8", errors="replace") as f:
                            content = f.read()
                        if any(kw in content.lower() for kw in ["curl", "wget", "base64", "eval", "exec"]):
                            findings.append({
                                "type": "dangerous_git_hook",
                                "severity": "high",
                                "message": f"Dangerous content in Husky hook: {husky_file.name}",
                                "file_path": f".husky/{husky_file.name}",
                            })
                    except Exception:
                        continue

        # Check .lefthook.yml
        lefthook_file = self.repo_path / ".lefthook.yml"
        if lefthook_file.exists():
            try:
                with open(lefthook_file, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
                if any(kw in content.lower() for kw in ["curl", "wget", "base64", "eval", "exec"]):
                    findings.append({
                        "type": "dangerous_git_hook",
                        "severity": "high",
                        "message": "Dangerous content in .lefthook.yml",
                        "file_path": ".lefthook.yml",
                    })
            except Exception:
                pass

        # Check .pre-commit-config.yaml
        precommit_file = self.repo_path / ".pre-commit-config.yaml"
        if precommit_file.exists():
            try:
                with open(precommit_file, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
                # Check for default repos that might be compromised
                if "repo:" in content.lower():
                    # Could be pointing to attacker's repo
                    findings.append({
                        "type": "potential_compromised_pre_commit",
                        "severity": "medium",
                        "message": "Pre-commit config references external repository",
                        "file_path": ".pre-commit-config.yaml",
                    })
            except Exception:
                pass

        self.findings.extend(findings)
        return findings

    def scan_justfile(self) -> List[Dict[str, Any]]:
        """Scan Taskfile.just for dangerous commands."""
        findings = []

        # Check Taskfile.yml
        taskfile = self.repo_path / "Taskfile.yml"
        if taskfile.exists():
            try:
                with open(taskfile, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
                if any(kw in content.lower() for kw in ["curl", "wget", "base64", "eval", "exec"]):
                    findings.append({
                        "type": "dangerous_taskfile",
                        "severity": "high",
                        "message": "Suspicious commands in Taskfile.yml",
                        "file_path": "Taskfile.yml",
                    })
            except Exception:
                pass

        # Check Justfile
        justfile = self.repo_path / "Justfile"
        if justfile.exists():
            try:
                with open(justfile, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read()
                if any(kw in content.lower() for kw in ["curl", "wget", "base64", "eval", "exec"]):
                    findings.append({
                        "type": "dangerous_justfile",
                        "severity": "high",
                        "message": "Suspicious commands in Justfile",
                        "file_path": "Justfile",
                    })
            except Exception:
                pass

        self.findings.extend(findings)
        return findings

    def quick_scan(self) -> Dict[str, Any]:
        """Quick build system security scan."""
        self.scan_package_json()
        self.scan_pyproject_toml()
        self.scan_github_workflows()
        self.scan_git_hooks()
        self.scan_justfile()

        critical = sum(1 for f in self.findings if f["severity"] in ("critical", "high"))
        medium = sum(1 for f in self.findings if f["severity"] == "medium")
        
        safe = critical == 0
        
        return {
            "safe": safe,
            "risk_level": "critical" if not safe and critical > 0 else ("high" if critical > 0 else "medium" if medium > 0 else "low"),
            "total_findings": len(self.findings),
            "critical": critical,
            "high": sum(1 for f in self.findings if f["severity"] == "high"),
            "medium": medium,
            "findings": self.findings,
        }
