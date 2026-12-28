"""Integration with CodeX CLI for enhanced security analysis.

Allows the git-safe-pull scanner to leverage CodeX's capabilities
for deeper code analysis and security assessment before pulling repositories.
"""

import json
import subprocess
import sys
import os
import shutil
from pathlib import Path
from typing import Dict, Any, Optional, List


class CodeXIntegration:
    """Integration layer for CodeX CLI."""
    
    def __init__(self, 
                 codex_path: Optional[str] = None,
                 timeout: int = 60,
                 model: str = "codex-platform"):
        """Initialize CodeX integration.
        
        Args:
            codex_path: Path to CodeX executable (auto-detect if None)
            timeout: Timeout in seconds for CodeX operations
            model: CodeX model to use for analysis
        """
        self.codex_path = codex_path or self._detect_codex()
        self.timeout = timeout
        self.model = model
    
    def _detect_codex(self) -> Optional[str]:
        """Attempt to detect CodeX installation."""
        possible_paths = [
            "codex",  # If in PATH
            "/usr/local/bin/codex",
            "/opt/OpenAI/codex",
            os.path.expanduser("~/codex"),
        ]
        
        for path in possible_paths:
            # Normalize to check if executable exists
            exe_path = path if os.path.isabs(path) else shutil.which(path)
            if exe_path:
                return exe_path
        
        # Try to find in PATH using 'which'
        try:
            result = subprocess.run(
                ["which", "codex"],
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
        """Use CodeX to analyze repository security.
        
        Args:
            repo_path: Path to the git repository
            focus_areas: Areas to focus analysis on
        
        Returns:
            Dictionary with CodeX analysis results
        """
        if not self.codex_path:
            return {
                "available": False,
                "error": "CodeX CLI not detected",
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
            
            # Execute CodeX analysis
            result = subprocess.run(
                [self.codex_path, "analyze", "--model", self.model, "--prompt", prompt],
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
            
            # Parse the output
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
                "error": "Could not parse CodeX analysis JSON",
                "risk_level": "unknown",
                "recommendation": "review_manually",
            }
            
        except subprocess.TimeoutExpired:
            return {
                "available": False,
                "error": "CodeX analysis timed out",
            }
        except Exception as e:
            return {
                "available": False,
                "error": f"CodeX analysis failed: {str(e)}",
            }
    
    def _prepare_repo_summary(self, repo_path: str) -> str:
        """Prepare a summary of the repository for CodeX analysis."""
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
                            codex_path: Optional[str] = None,
                            model: str = "codex-platform") -> Dict[str, Any]:
    """Quick security analysis using CodeX.
    
    Args:
        repo_path: Path to the git repository
        codex_path: Path to CodeX executable
        model: CodeX model to use
    
    Returns:
        Dictionary with security analysis results
    """
    integration = CodeXIntegration(codex_path, model=model)
    return integration.analyze_repository_security(repo_path)


if __name__ == "__main__":
    import os
    repo = os.environ.get("GIT_REPO_PATH", ".")
    result = quick_security_analysis(repo, codex_path=os.environ.get("CODEX_PATH"))
    print(json.dumps(result, indent=2))
