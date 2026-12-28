"""Integration with OpenCode for enhanced security scanning.

Allows OpenCode to leverage git-safe-pull's capabilities for pre-pull
security assessment of git repositories before they are pulled into a
local system or development environment.
"""

import json
import subprocess
import sys
import os
from pathlib import Path
from typing import Dict, Any, Optional, List


class OpenCodeIntegration:
    """Integration layer for OpenCode."""
    
    def __init__(self, 
                 opencode_path: Optional[str] = None,
                 timeout: int = 120):
        """Initialize OpenCode integration.
        
        Args:
            opencode_path: Path to OpenCode executable (auto-detect if None)
            timeout: Timeout in seconds for OpenCode operations
        """
        self.opencode_path = opencode_path or self._detect_opencode()
        self.timeout = timeout
    
    def _detect_opencode(self) -> Optional[str]:
        """Attempt to detect OpenCode installation."""
        possible_paths = [
            "opencode",  # If in PATH
            "/usr/local/bin/opencode",
            "/opt/opencode/opencode",
            os.path.expanduser("~/opencode"),
        ]
        
        for path in possible_paths:
            exe_path = path if os.path.isabs(path) else shutil.which(path.split('/')[-1]) if '/' in path else None
            if exe_path:
                return exe_path
        
        # Try to find in PATH using 'which'
        try:
            result = subprocess.run(
                ["which", "opencode"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode == 0 and result.stdout.strip():
                return result.stdout.strip()
        except Exception:
            pass
        
        return None
    
    def scan_repository_security(self, 
                                 repo_path: str,
                                 focus_areas: Optional[List[str]] = None) -> Dict[str, Any]:
        """Use OpenCode to analyze repository security.
        
        Args:
            repo_path: Path to the git repository
            focus_areas: Areas to focus analysis on
        
        Returns:
            Dictionary with OpenCode analysis results
        """
        if not self.opencode_path:
            return {
                "available": False,
                "error": "OpenCode CLI not detected",
            }
        
        try:
            # Prepare the repository summary for analysis
            repo_summary = self._prepare_repo_summary(repo_path)
            
            # Build the analysis prompt
            focus_str = ", ".join(focus_areas) if focus_areas else "general security"
            
            prompt = f"""You are a security expert analyzing a git repository for potential security risks before it is pulled into a local system or development environment.

Repository path: {repo_path}

Please analyze this repository for:
1. Malicious code patterns
2. Crawler/spider code intent  
3. Code injection vulnerabilities  
4. Suspicious imports and dependencies
5. Obfuscated or hidden code
6. Data exfiltration risks
7. Prompt injection patterns in instruction files
8. Dangerous Git configuration (.git/config)
9. Malicious submodule configurations
10. Build system supply chain risks

Repository summary:
{repo_summary}

Focus areas: {focus_str}

Provide a comprehensive security assessment with:
- Risk level (low/medium/high/critical)
- Specific findings with file paths and line numbers
- Recommendations (pull with caution, don't pull, needs review)
- Confidence level (0.0-1.0)
- Required containment level (none, container, microVM, sandbox)

Format your response as JSON with the following structure:
{{
  "risk_level": "low|medium|high|critical",
  "findings": [
    {{
      "type": "crawler|injection|malware|import|obfuscation|exfiltration|prompt_injection|git_config|submodule|build_system",
      "severity": "low|medium|high|critical",
      "message": "detailed description",
      "file_path": "relative path from repo root",
      "line_number": <optional>,
      "confidence": 0.0-1.0
    }}
  ],
  "recommendation": "pull|review|don't_pull",
  "confidence": 0.0-1.0,
  "containment_required": "none|container|microVM|sandbox"
}}"""
            
            # Execute OpenCode analysis
            result = subprocess.run(
                [self.opencode_path, "analyze", "--prompt", prompt],
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
            
            # Parse the output
            output = result.stdout
            if result.returncode != 0:
                # Try parsing anyway, might have partial output
                pass
            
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
            
            # Return raw output if JSON parsing fails
            return {
                "available": True,
                "raw_output": output,
                "error": "Could not parse OpenCode analysis JSON",
                "risk_level": "unknown",
                "recommendation": "review_manually",
                "confidence": 0.0,
                "containment_required": "none"
            }
            
        except subprocess.TimeoutExpired:
            return {
                "available": False,
                "error": "OpenCode analysis timed out",
            }
        except Exception as e:
            return {
                "available": False,
                "error": f"OpenCode analysis failed: {str(e)}",
            }
    
    def _prepare_repo_summary(self, repo_path: str) -> str:
        """Prepare a summary of the repository for OpenCode analysis."""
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


# Convenience function for quick integration
def quick_security_analysis(repo_path: str, 
                          opencode_path: Optional[str] = None) -> Dict[str, Any]:
    """Quick security analysis using OpenCode.
    
    Args:
        repo_path: Path to the git repository
        opencode_path: Path to OpenCode executable
    
    Returns:
        Dictionary with security analysis results
    """
    integration = OpenCodeIntegration(opencode_path)
    return integration.scan_repository_security(repo_path)


if __name__ == "__main__":
    # Simple test when run directly
    import os
    import shutil
    repo = os.environ.get("GIT_REPO_PATH", ".")
    result = quick_security_analysis(repo, opencode_path=os.environ.get("OPENCODE_PATH"))
    print(json.dumps(result, indent=2))
