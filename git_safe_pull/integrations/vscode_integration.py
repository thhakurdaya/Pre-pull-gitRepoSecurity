"""Integration with VSCode CLI and security extensions for repository scanning.

Enables the git-safe-pull scanner to leverage VSCode's capabilities
for code analysis and security assessment before pulling repositories.
"""

import json
import subprocess
import os
import shutil
from pathlib import Path
from typing import Dict, Any, Optional, List


class VSCodeIntegration:
    """Integration layer for VSCode CLI and security extensions."""
    
    def __init__(self, 
                 vscode_path: Optional[str] = None,
                 use_extension: bool = True,
                 timeout: int = 60):
        """Initialize VSCode integration.
        
        Args:
            vscode_path: Path to VSCode executable (auto-detect if None)
            use_extension: Whether to use VSCode security extension
            timeout: Timeout in seconds for VSCode operations
        """
        self.vscode_path = vscode_path or self._detect_vscode()
        self.use_extension = use_extension
        self.timeout = timeout
    
    def _detect_vscode(self) -> Optional[str]:
        """Attempt to detect VSCode installation."""
        possible_paths = [
            "code",  # If in PATH (code is VSCode CLI)
            "/usr/local/bin/code",
            "/usr/bin/code",
            os.path.expanduser("~/Library/Application Support/Code - OSS/bin/code"),
            os.path.expanduser("~/snap/code/current/bin/code"),
        ]
        
        for path in possible_paths:
            exe_path = path if os.path.isabs(path) else shutil.which(path.split('/')[-1]) if '/' in path else None
            if exe_path:
                return exe_path
        
        # Try to find in PATH
        try:
            result = subprocess.run(
                ["which", "code"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
        except Exception:
            pass
        
        return None
    
    def analyze_repository_security(self, 
                                    repo_path: str,
                                    focus_areas: Optional[List[str]] = None) -> Dict[str, Any]:
        """Use VSCode to analyze repository security.
        
        Args:
            repo_path: Path to the git repository
            focus_areas: Areas to focus analysis on
        
        Returns:
            Dictionary with VSCode analysis results
        """
        if not self.vscode_path:
            return {
                "available": False,
                "error": "VSCode CLI not detected",
            }
        
        try:
            # Prepare the repository summary for analysis
            repo_summary = self._prepare_repo_summary(repo_path)
            
            # Build the analysis prompt
            focus_str = ", ".join(focus_areas) if focus_areas else "general security"
            
            prompt = f"""You are a security expert analyzing a git repository for potential security risks before it is pulled into a local system.

Repository path: {repo_path}

Please analyze this repository for:
1. Malicious code patterns
2. Crawler/spider code intent
3. Code injection vulnerabilities  
4. Suspicious imports and dependencies
5. Obfuscated or hidden code
6. Data exfiltration risks

Repository summary:
{repo_summary}

Focus areas: {focus_str}

Provide a comprehensive security assessment with:
- Risk level (low/medium/high/critical)
- Specific findings with file paths and line numbers
- Recommendations (pull with caution, don't pull, needs review)
- Confidence level (0.0-1.0)

Format your response as JSON with the following structure:
{{
  "risk_level": "low|medium|high|critical",
  "findings": [
    {{
      "type": "crawler|injection|malware|import|obfuscation|exfiltration",
      "severity": "low|medium|high|critical",
      "message": "detailed description",
      "file_path": "relative path from repo root",
      "line_number": <optional>,
      "confidence": 0.0-1.0
    }}
  ],
  "recommendation": "pull|review|don't_pull",
  "confidence": 0.0-1.0
}}"""
            
            # Execute VSCode analysis (using --wait for synchronous output)
            result = subprocess.run(
                [self.vscode_path, "--folder", repo_path, "--command", "security.analyze"],
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
            
            output = result.stdout
            
            # Try to extract JSON from the output
            try:
                json_start = output.find('{')
                json_end = output.rfind('}') + 1
                if json_start >= 0 and json_end > json_start:
                    json_str = output[json_start:json_end]
                    analysis = json.loads(json_str)
                    analysis["available"] = True
                    analysis["raw_output"] = output
                    return analysis
            except (json.JSONDecodeError, ValueError):
                pass
            
            return {
                "available": True,
                "raw_output": output,
                "error": "Could not parse VSCode analysis JSON",
                "risk_level": "unknown",
                "recommendation": "review_manually",
            }
            
        except subprocess.TimeoutExpired:
            return {
                "available": False,
                "error": "VSCode analysis timed out",
            }
        except Exception as e:
            return {
                "available": False,
                "error": f"VSCode analysis failed: {str(e)}",
            }
    
    def _prepare_repo_summary(self, repo_path: str) -> str:
        """Prepare a summary of the repository for VSCode analysis."""
        import os
        
        summary_parts = []
        repo = Path(repo_path)
        
        if repo.exists():
            summary_parts.append(f"Repository exists at: {repo_path}")
            
            # Count files
            file_count = 0
            py_count = 0
            try:
                for root, dirs, files in os.walk(repo):
                    if ".git" in root:
                        continue
                    file_count += len(files)
                    py_count += sum(1 for f in files if f.endswith('.py'))
            except Exception:
                pass
            
            summary_parts.append(f"Total files: {file_count}")
            summary_parts.append(f"Python files: {py_count}")
            
            if (repo / ".git").exists():
                summary_parts.append("Valid git repository")
            
            try:
                top_level = list(repo.iterdir())[:20]
                items = []
                for item in top_level:
                    if item.is_dir():
                        items.append(f"dir: {item.name}")
                    else:
                        items.append(f"file: {item.name}")
                summary_parts.append(f"Top-level items: {', '.join(items)}")
            except Exception:
                summary_parts.append("Could not list top-level items")
        
        return "\n".join(summary_parts)


# Convenience function
def quick_security_analysis(repo_path: str, 
                            vscode_path: Optional[str] = None,
                            use_extension: bool = True) -> Dict[str, Any]:
    """Quick security analysis using VSCode.
    
    Args:
        repo_path: Path to the git repository
        vscode_path: Path to VSCode/code executable
        use_extension: Whether to use VSCode security extension
    
    Returns:
        Dictionary with security analysis results
    """
    integration = VSCodeIntegration(vscode_path, use_extension)
    return integration.analyze_repository_security(repo_path)


if __name__ == "__main__":
    import os
    repo = os.environ.get("GIT_REPO_PATH", ".")
    result = quick_security_analysis(repo, vscode_path=os.environ.get("VSCODE_PATH"))
    print(json.dumps(result, indent=2))
