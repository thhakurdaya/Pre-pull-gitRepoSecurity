#!/usr/bin/env python3
"""Git Safe Pull CLI - Pre-pull security scanner for git repositories.

Provides a command-line interface for scanning git repositories
before they are pulled into a local system, protecting against
malicious code, crawlers, code injection, prompt injection,
supply chain attacks, and other security risks.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from agent_reach.utils.paths import home_dir

# Import git-safe-pull modules
from .scanners.repo_scanner import RepositoryScanner, scan_repo
from .scanners.malware_scanner import MalwareScanner, quick_scan as quick_malware_scan
from .scanners.git_integration import GitIntegration, safe_repo_check
from .scanners.prompt_injection_scanner import PromptInjectionScanner, quick_prompt_scan
from .scanners.git_submodule_scanner import GitSubmoduleScanner, quick_submodule_scan
from .scanners.build_system_scanner import BuildSystemScanner, quick_build_scan
from .integrations.claude_code import ClaudeCodeIntegration, quick_security_analysis as claude_quick_analysis
from .integrations.codex_integration import CodeXIntegration, quick_security_analysis as codex_quick_analysis
from .integrations.vscode_integration import VSCodeIntegration, quick_security_analysis as vscode_quick_analysis


__version__ = "1.0.0"
__description__ = "Pre-pull security scanner for git repositories"


def _detect_tool(tool_name: str, env_var: str) -> Optional[str]:
    """Detect a CLI tool from environment variable or PATH."""
    # Check environment variable first
    path = os.environ.get(env_var)
    if path and os.path.exists(path):
        return path
    
    # Try to find in PATH
    try:
        result = subprocess.run(
            ["which", tool_name],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except Exception:
        pass
    
    return None


def cmd_scan(args):
    """Handle the 'scan' command."""
    repo_path = args.repo_path
    
    print(f"\n{'='*60}")
    print(f"Git Safe Pull - Comprehensive Repository Security Scan")
    print(f"{'='*60}")
    print(f"Repository: {repo_path}")
    print()
    
    # === Phase 1: Zero-Touch Reconnaissance ===
    print("🔍 Phase 1: Zero-Touch Reconnaissance")
    print("-" * 60)
    
    # Basic built-in scan
    result = scan_repo(repo_path)
    
    print(f"  Risk Level: {result.get('risk_level', 'unknown')}")
    print(f"  Safe to pull: {result.get('safe', True)}")
    print(f"  Total findings: {result.get('total_findings', 0)}")
    print(f"  - Critical: {result.get('critical', 0)}")
    print(f"  - High: {result.get('high', 0)}")
    print(f"  - Medium: {result.get('medium', 0)}")
    print(f"  - Low: {result.get('low', 0)}")
    
    if result.get("findings"):
        print("  Findings:")
        for finding in result.get("findings", [])[:5]:
            severity_emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
            emoji = severity_emoji.get(finding.get("severity", "low"), "⚪")
            message = finding.get("message", "Unknown finding")
            file_path = finding.get("file_path", "")
            if file_path:
                message += f" ({file_path})"
            print(f"    {emoji} {message}")
    
    if result.get("summary"):
        print(f"  Summary: {result.get('summary')}")
    
    # === Phase 2: Prompt Injection Scan ===
    print("\n🤖 Phase 2: Prompt Injection & Context Poisoning Scan")
    print("-" * 60)
    prompt_result = quick_prompt_scan(repo_path)
    
    print(f"  Risk Level: {prompt_result.get('risk_level', 'unknown')}")
    print(f"  Safe: {prompt_result.get('safe', True)}")
    print(f"  Total findings: {prompt_result.get('total_findings', 0)}")
    print(f"  - Critical: {prompt_result.get('critical', 0)}")
    print(f"  - High: {prompt_result.get('high', 0)}")
    print(f"  - Medium: {prompt_result.get('medium', 0)}")
    print(f"  - Low: {prompt_result.get('low', 0)}")
    
    if prompt_result.get("findings"):
        print("  Findings:")
        for finding in prompt_result.get("findings", [])[:5]:
            msg = finding.get("message", "Unknown")
            ftype = finding.get("type", "unknown")
            sev = finding.get("severity", "unknown")
            print(f"    - [{ftype}] {sev}: {msg}")
    
    # === Phase 3: Git Submodule Scan ===
    print("\n📦 Phase 3: Git Submodule Security Scan")
    print("-" * 60)
    submodule_result = quick_submodule_scan(repo_path)
    
    print(f"  Risk Level: {submodule_result.get('risk_level', 'unknown')}")
    print(f"  Safe: {submodule_result.get('safe', True)}")
    print(f"  Total findings: {submodule_result.get('total_findings', 0)}")
    print(f"  - Critical: {submodule_result.get('critical', 0)}")
    print(f"  - High: {submodule_result.get('high', 0)}")
    print(f"  - Medium: {submodule_result.get('medium', 0)}")
    
    if submodule_result.get("findings"):
        print("  Findings:")
        for finding in submodule_result.get("findings", [])[:5]:
            msg = finding.get("message", "Unknown")
            ftype = finding.get("type", "unknown")
            sev = finding.get("severity", "unknown")
            url = finding.get("url", "")
            if url:
                msg += f" ({url})"
            print(f"    - [{ftype}] {sev}: {msg}")
    
    # === Phase 4: Build System & Supply Chain Scan ===
    print("\n📋 Phase 4: Build System & Supply Chain Scan")
    print("-" * 60)
    build_result = quick_build_scan(repo_path)
    
    print(f"  Risk Level: {build_result.get('risk_level', 'unknown')}")
    print(f"  Safe: {build_result.get('safe', True)}")
    print(f"  Total findings: {build_result.get('total_findings', 0)}")
    print(f"  - Critical: {build_result.get('critical', 0)}")
    print(f"  - High: {build_result.get('high', 0)}")
    print(f"  - Medium: {build_result.get('medium', 0)}")
    
    if build_result.get("findings"):
        print("  Findings:")
        for finding in build_result.get("findings", [])[:5]:
            msg = finding.get("message", "Unknown")
            ftype = finding.get("type", "unknown")
            sev = finding.get("severity", "unknown")
            fpath = finding.get("file_path", "")
            if fpath:
                msg += f" ({fpath})"
            print(f"    - [{ftype}] {sev}: {msg}")
    
    # === AI Tool Integrations ===
    print("\n🤖 AI Tool Integrations")
    print("-" * 60)
    
    # Check Claude Code
    Claude_path = _detect_tool("claude-code", "ANTHROPIC_CLI_PATH")
    if Claude_path:
        print(f"  Claude Code: ✅ Available (for deeper analysis)")
        try:
            claude_result = claude_quick_analysis(repo_path, claude_code_path=Claude_path)
            print(f"    Risk: {claude_result.get('risk_level', 'unknown')}")
            print(f"    Recommendation: {claude_result.get('recommendation', 'unknown')}")
        except Exception as e:
            print(f"    Error: {str(e)[:100]}")
    else:
        print(f"  Claude Code: ❌ Not detected")
    
    # Check CodeX
    CodeX_path = _detect_tool("codex", "CODEX_CLI_PATH")
    if CodeX_path:
        print(f"  CodeX: ✅ Available (for deeper analysis)")
        try:
            codex_result = codex_quick_analysis(repo_path, codex_path=CodeX_path)
            print(f"    Risk: {codex_result.get('risk_level', 'unknown')}")
            print(f"    Recommendation: {codex_result.get('recommendation', 'unknown')}")
        except Exception as e:
            print(f"    Error: {str(e)[:100]}")
    else:
        print(f"  CodeX: ❌ Not detected")
    
    # Check VSCode
    VSCODE_path = _detect_tool("code", "VSCODE_CLI_PATH")
    if VSCODE_path:
        print(f"  VSCode: ✅ Available (for deeper analysis)")
        try:
            vscode_result = vscode_quick_analysis(repo_path, vscode_path=VSCODE_path)
            print(f"    Risk: {vscode_result.get('risk_level', 'unknown')}")
            print(f"    Recommendation: {vscode_result.get('recommendation', 'unknown')}")
        except Exception as e:
            print(f"    Error: {str(e)[:100]}")
    else:
        print(f"  VSCode: ❌ Not detected")
    
    # Final safety recommendation
    print("\n" + "="*60)
    _display_final_recommendation(result, prompt_result, submodule_result, build_result)
    print("="*60 + "\n")
    
    # Exit code based on safety
    if not result.get("safe", True) or not prompt_result.get("safe", True) or not submodule_result.get("safe", True) or not build_result.get("safe", True):
        return 1
    return 0


def _display_final_recommendation(*results):
    """Display the final safety recommendation based on all scan results."""
    risk_data = {
        "built_in": results[0].get("risk_level", "unknown"),
        "prompt_injection": results[1].get("risk_level", "unknown"),
        "submodule": results[2].get("risk_level", "unknown"),
        "build_system": results[3].get("risk_level", "unknown"),
    }
    
    # Determine the worst risk level
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
    worst_level = max(risk_data.keys(), key=lambda k: severity_order.get(k, 0))
    worst_severity = severity_order.get(worst_level, 0)
    
    if worst_severity >= 3:  # critical or high
        print("⚠️  SAFETY RECOMMENDATION: Do NOT pull this repository without thorough review")
        if worst_level == "critical":
            print("   ❌ Critical security risks detected - recommended to avoid")
        elif worst_level == "high":
            print("   ❌ High severity issues found - requires code review before pulling")
    elif worst_severity == 2:  # medium
        print("⚠️  SAFETY RECOMMENDATION: Proceed with caution. Review all findings before pulling")
    elif worst_severity == 1:  # low
        print("✅ SAFETY RECOMMENDATION: Repository appears safe to pull (with normal caution)")
    else:
        print("❓ SAFETY RECOMMENDATION: Unknown risk level - manual review required")
    
    # Show AI tool recommendations
    ai_recs = []
    for tool_name, result_data in [("Claude", risk_data.get("prompt_injection", "")), 
                                    ("CodeX", risk_data.get("build_system", "")),
                                    ("VSCode", "")]:
        if tool_data := {"Claude": risk_data.get("prompt_injection"), 
                         "CodeX": risk_data.get("build_system")}.get(tool_name):
            if tool_data != "unknown":
                ai_recs.append(f"{tool_name}: {tool_data}")
    
    if ai_recs:
        print("AI tool recommendations:")
        for rec in ai_recs:
            print(f"  - {rec}")


def cmd_quick(args):
    """Handle the 'quick' command."""
    repo_path = args.repo_path
    
    print(f"\nGit Safe Pull - Quick Security Scan")
    print(f"{'='*50}")
    print(f"Repository: {repo_path}")
    print()
    
    # Quick built-in scan
    result = quick_malware_scan(repo_path)
    
    print(f"Risk Level: {result.get('risk_level', 'unknown')}")
    print(f"Safe to pull: {result.get('safe', True)}")
    print(f"Total findings: {result.get('total_findings', 0)}")
    print(f"  - Critical: {result.get('critical', 0)}")
    print(f"  - High: {result.get('high', 0)}")
    print(f"  - Medium: {result.get('medium', 0)}")
    print(f"  - Low: {result.get('low', 0)}")
    
    if result.get("findings"):
        print("\nFindings:")
        for finding in result.get("findings", [])[:5]:
            severity_emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
            emoji = severity_emoji.get(finding.get("severity", "low"), "⚪")
            message = finding.get("message", "Unknown finding")
            file_path = finding.get("file_path", "")
            if file_path:
                message += f" ({file_path})"
            print(f"  {emoji} {message}")
    
    if result.get("summary"):
        print(f"\nSummary: {result.get('summary')}")
    
    print()
    
    if not result.get("safe", True):
        print("⚠️  Security risks detected - exercise caution before pulling")
        return 1
    print("✅ No significant security risks detected")
    return 0


def cmd_integrate(args):
    """Handle the 'integrate' command - show available integrations."""
    print(f"\nGit Safe Pull - Available Integrations")
    print(f"{'='*50}")
    print()
    
    # Check Claude Code
    Claude_path = _detect_tool("claude-code", "ANTHROPIC_CLI_PATH")
    print(f"Claude Code: {'✅ Available' if Claude_path else '❌ Not detected'}")
    if Claude_path:
        print(f"  Path: {Claude_path}")
    
    # Check CodeX
    CodeX_path = _detect_tool("codex", "CODEX_CLI_PATH")
    print(f"CodeX: {'✅ Available' if CodeX_path else '❌ Not detected'}")
    if CodeX_path:
        print(f"  Path: {CodeX_path}")
    
    # Check VSCode
    VSCODE_path = _detect_tool("code", "VSCODE_CLI_PATH")
    print(f"VSCode: {'✅ Available' if VSCODE_path else '❌ Not detected'}")
    if VSCODE_path:
        print(f"  Path: {VSCODE_path}")
    
    print()


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="git-safe-pull",
        description="Pre-pull security scanner for git repositories",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    
    parser.add_argument(
        "--version",
        action="version",
        version=f"git-safe-pull {__version__}",
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    
    # Scan command
    scan_parser = subparsers.add_parser(
        "scan",
        help="Run comprehensive security scan on a git repository",
    )
    scan_parser.add_argument(
        "repo_path",
        help="Path to the git repository to scan",
    )
    scan_parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Skip AI-powered analysis (Claude Code, CodeX, VSCode)",
    )
    scan_parser.add_argument(
        "--cli-only",
        action="store_true",
        help="Only use CLI-built-in analysis (no AI tools)",
    )
    
    # Quick command
    quick_parser = subparsers.add_parser(
        "quick",
        help="Run quick security scan on a git repository",
    )
    quick_parser.add_argument(
        "repo_path",
        help="Path to the git repository to scan",
    )
    
    # Integrate command
    integrate_parser = subparsers.add_parser(
        "integrate",
        help="Show available AI tool integrations",
    )
    
    args = parser.parse_args()
    
    if args.command == "scan":
        return cmd_scan(args)
    elif args.command == "quick":
        return cmd_quick(args)
    elif args.command == "integrate":
        cmd_integrate(args)
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())
