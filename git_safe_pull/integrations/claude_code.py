"""Integration with Claude Code CLI for enhanced security analysis.

Allows the git-safe-pull scanner to leverage Claude Code's capabilities
for deeper code analysis and security assessment before pulling repositories.
"""

import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, Any, Optional, List


class ClaudeCodeIntegration:
    """Integration layer for Claude Code CLI."""
    
    def __init__(self, 
                 claude_code_path: Optional[str] = None,
                 timeout: int = 60):
        """Initialize Claude Code integration.
        
        Args:
            claude_code_path: Path to Claude Code executable (auto-detect if None)
            timeout: Timeout in seconds for Claude Code operations
        """
        self.claude_code_path = claude_code_path or self._detect_claude_code()
        self.timeout = timeout
    
    def _detect_claude_code(self) -> Optional[str]:
        """Attempt to detect Claude Code installation."""
        # Common detection methods
        possible_paths = [
            "claude-code",  # If in PATH
            "/usr/local/bin/claude-code",
            "/opt/anthropic/claude-code",
            os.path.expanduser("~/claude-code"),
        ]
        
        for path in possible_paths:
            try:
                result = subprocess.run(
                    [path, "--version"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if result.returncode == 0:
                    return path
            except Exception:
                continue
        
        # Try to find in PATH
        try:
            result = subprocess.run(
                ["which", "claude-code"],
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
        """Use Claude Code to analyze repository security.
        
        Args:
            repo_path: Path to the git repository
            focus_areas: Areas to focus analysis on (e.g., ["crawler", "injection", "malware"])
        
        Returns:
            Dictionary with Claude Code analysis results
        """
        if not self.claude_code_path:
            return {
                "available": False,
                "error": "Claude Code CLI not detected",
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
            
            # Execute Claude Code analysis
            result = subprocess.run(
                [self.claude_code_path, "analyze", "--prompt", prompt],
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
                # Find JSON block in output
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
                "error": "Could not parse Claude Code analysis JSON",
                "risk_level": "unknown",
                "recommendation": "review_manually",
            }
            
        except subprocess.TimeoutExpired:
            return {
                "available": False,
                "error": "Claude Code analysis timed out",
            }
        except Exception as e:
            return {
                "available": False,
                "error": f"Claude Code analysis failed: {str(e)}",
            }
    
    def _prepare_repo_summary(self, repo_path: str) -> str:
        """Prepare a summary of the repository for Claude Code analysis."""
        import os
        
        summary_parts = []
        
        # Get basic repo info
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
            
            # Check for .git directory
            if (repo / ".git").exists():
                summary_parts.append("Valid git repository")
            
            # List top-level directories and files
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
                            claude_code_path: Optional[str] = None) -> Dict[str, Any]:
    """Quick security analysis using Claude Code.
    
    Args:
        repo_path: Path to the git repository
        claude_code_path: Path to Claude Code executable
    
    Returns:
        Dictionary with security analysis results
    """
    integration = ClaudeCodeIntegration(claude_code_path)
    return integration.analyze_repository_security(repo_path)


if __name__ == "__main__":
    # Simple test when run directly
    import os
    repo = os.environ.get("GIT_REPO_PATH", ".")
    result = quick_security_analysis(repo, claude_code_path=os.environ.get("CLAUDE_CODE_PATH"))
    print(json.dumps(result, indent=2))
