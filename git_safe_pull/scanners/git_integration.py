"""Git integration module for repository metadata and operations.

Provides utilities for interacting with git repositories:
- Remote analysis
- Commit history inspection
- Branch and tag information
- Git operation utilities
"""

import subprocess
import re
from pathlib import Path
from typing import Dict, Any, List, Optional


class GitIntegration:
    """Handles git repository operations and metadata inspection."""
    
    def __init__(self, repo_path: Path):
        self.repo_path = repo_path.resolve()
        self._git_dir = self.repo_path / ".git"
    
    def _run_git(self, *args: str, cwd: Optional[Path] = None) -> Optional[str]:
        """Run a git command and return stdout."""
        if cwd is None:
            cwd = self.repo_path
        
        try:
            result = subprocess.run(
                ["git"] + list(args),
                capture_output=True,
                text=True,
                timeout=30,
                cwd=str(cwd),
            )
            if result.returncode != 0:
                return None
            return result.stdout.strip()
        except (subprocess.TimeoutExpired, FileNotFoundError, Exception):
            return None
    
    def is_git_repo(self) -> bool:
        """Check if the path is a valid git repository."""
        return self._git_dir.is_dir()
    
    def get_current_branch(self) -> Optional[str]:
        """Get the current branch name."""
        result = self._run_git("branch", "--show-current")
        return result if result else None
    
    def get_last_commit(self) -> Optional[Dict[str, Any]]:
        """Get information about the last commit."""
        commit_hash = self._run_git("rev-parse", "HEAD")
        if not commit_hash:
            return None
        
        # Get commit message
        msg_result = self._run_git("log", "-1", "--format=%B", f"{commit_hash}")
        
        # Get commit author and date
        author_result = self._run_git("log", "-1", "--format=%an <%ae>", f"{commit_hash}")
        date_result = self._run_git("log", "-1", "--format=%ci", f"{commit_hash}")
        
        # Get files changed
        files_result = self._run_git("show", "--stat", "-1", f"{commit_hash}")
        
        commit_info = {
            "hash": commit_hash,
            "subject": msg_result.split('\n')[0] if msg_result else "",
            "full_msg": msg_result or "",
            "author": author_result or "",
            "date": date_result or "",
            "files_changed": [],
        }
        
        if files_result:
            for line in files_result.split('\n'):
                # Parse "filename | N lines" format
                if ' | ' in line:
                    filename = line.split(' | ')[0].strip()
                    if filename and filename != "/dev/null":
                        commit_info["files_changed"].append(filename)
                elif line and not line.startswith(' '):
                    # First line might be filename
                    if line.strip():
                        commit_info["files_changed"].append(line.strip())
        
        return commit_info
    
    def get_last_commit_info(self) -> Dict[str, Any]:
        """Get last commit information (alias for get_last_commit)."""
        return self.get_last_commit() or {}
    
    def get_remote_info(self) -> Dict[str, Any]:
        """Get remote repository information."""
        remotes = {}
        
        # Get remote names and URLs
        result = self._run_git("remote")
        if not result:
            return remotes
        
        remote_names = result.split('\n')
        
        for remote_name in remote_names:
            if not remote_name:
                continue
            
            # Get remote URL
            url_result = self._run_git("remote", "get-url", remote_name)
            if not url_result:
                continue
            
            # Get remote fetch/push URLs
            fetch_result = self._run_git("remote", "get-url", f"{remote_name}/fetch")
            push_result = self._run_git("remote", "get-url", f"{remote_name}/push")
            
            # Determine if it's a read/write remote
            is_readonly = False
            if "github.com" in url_result or "gitlab.com" in url_result:
                # Check for readonly patterns
                is_readonly = "readonly" in url_result.lower() or "git@" not in url_result.lower()
            
            remotes[remote_name] = {
                "url": url_result,
                "fetch_url": fetch_result or "",
                "push_url": push_result or "",
                "is_readonly": is_readonly,
            }
        
        return remotes
    
    def get_remotes(self) -> List[Dict[str, Any]]:
        """Get list of remote repositories."""
        return list(self.get_remote_info().values())
    
    def get_branches(self) -> List[str]:
        """Get all local branches."""
        result = self._run_git("branch")
        if not result:
            return []
        
        branches = []
        for line in result.split('\n'):
            line = line.strip()
            if line.startswith('*'):
                # Current branch
                branches.append(line[2:].strip())
            elif line:
                branches.append(line.strip())
        
        return branches
    
    def get_tags(self) -> List[str]:
        """Get all tags in the repository."""
        result = self._run_git("tag")
        if not result:
            return []
        
        return [tag.strip() for tag in result.split('\n') if tag.strip()]
    
    def get_commits_since(self, since_date: str) -> List[Dict[str, Any]]:
        """Get commits since a specific date."""
        result = self._run_git(
            "log",
            "--since", since_date,
            "--format=%H|%an <%ae>|%s|%ad",
        )
        
        if not result:
            return []
        
        commits = []
        for line in result.split('\n'):
            if '|' in line:
                parts = line.split('|')
                if len(parts) >= 4:
                    commits.append({
                        "hash": parts[0],
                        "author": parts[1],
                        "subject": parts[2],
                        "date": parts[3],
                    })
        
        return commits
    
    def check_protected_branch(self, branch_name: str) -> bool:
        """Check if a branch is protected (e.g., main, master)."""
        protected_branches = ["main", "master", "develop", "production"]
        return branch_name.lower() in protected_branches
    
    def get_file_history(self, file_path: str) -> List[Dict[str, Any]]:
        """Get git history for a specific file."""
        result = self._run_git(
            "log",
            "--",
            file_path,
            "--format=%H|%an <%ae>|%s|%ad",
        )
        
        if not result:
            return []
        
        history = []
        for line in result.split('\n'):
            if '|' in line:
                parts = line.split('|')
                if len(parts) >= 4:
                    history.append({
                        "hash": parts[0],
                        "author": parts[1],
                        "subject": parts[2],
                        "date": parts[3],
                    })
        
        return history
    
    def check_sensitive_files(self) -> List[str]:
        """Check if repository contains sensitive files."""
        sensitive_patterns = [
            ".env",
            "config.yaml",
            "config.yml",
            "settings.py",
            "secrets",
            "credentials",
            "api_key",
            "password",
        ]
        
        found = []
        try:
            for root, dirs, files in os.walk(self.repo_path):
                # Skip .git
                if ".git" in root:
                    continue
                
                for file in files:
                    file_path = Path(root) / file
                    rel_path = file_path.relative_to(self.repo_path)
                    rel_str = str(rel_path)
                    
                    for pattern in sensitive_patterns:
                        if pattern.lower() in rel_str.lower():
                            if rel_str not in found:
                                found.append(rel_str)
        except Exception:
            pass
        
        return found


def safe_repo_check(repo_path: str | Path) -> Dict[str, Any]:
    """Quick git repository safety check.
    
    Args:
        repo_path: Path to the git repository
    
    Returns:
        Dictionary with basic git repository safety assessment
    """
    git = GitIntegration(Path(repo_path).resolve())
    
    if not git.is_git_repo():
        return {
            "is_git_repo": False,
            "error": "Not a git repository",
        }
    
    return {
        "is_git_repo": True,
        "current_branch": git.get_current_branch() or "unknown",
        "branches": git.get_branches(),
        "tags": git.get_tags(),
        "remotes": git.get_remotes(),
        "has_sensitive_files": len(git.check_sensitive_files()) > 0,
        "sensitive_files": git.check_sensitive_files(),
        "last_commit": git.get_last_commit_info(),
    }
