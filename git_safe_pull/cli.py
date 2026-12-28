#!/usr/bin/env python3
"""Git Safe Pull CLI - Pre-pull security scanner for git repositories.

Provides a command-line interface for scanning git repositories
before they are pulled into a local system, protecting against
malicious code, crawlers, and other security risks.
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
from .scanners.malware_scanner import MalwareScanner, quick_scan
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
    print(f"Git Safe Pull - Repository Security Scan")
    print(f"{'='*60}")
    print(f"Repository: {repo_path}")
    print()
    
    # Basic scan using built-in scanner
    print("🔍 Running built-in security scan...")
    result = scan_repo(repo_path)
    
    # Display results
    _display_scan_results(result)
    
    # Check if Claude Code is available for deeper analysis
    if not args.no_ai and not args.claude_only:
        Claude_path = _detect_tool("claude-code", "ANTHROPIC_CLI_PATH")
        if Claude_path:
            print("\n🤖 Claude Code available for deeper analysis...")
            claude_result = claude_quick_analysis(repo_path, claude_code_path=Claude_path)
            _display_claude_results(claude_result)
        else:
            print("\n🤖 Claude Code not detected - skipping AI analysis")
    
    # Check if CodeX is available for deeper analysis
    if not args.no_ai and not args.claude_only:
        CodeX_path = _detect_tool("codex", "CODEX_CLI_PATH")
        if CodeX_path:
            print("\n🤖 CodeX available for deeper analysis...")
            codex_result = codex_quick_analysis(repo_path, codex_path=CodeX_path)
            _display_codex_results(codex_result)
        else:
            print("\n🤖 CodeX not detected - skipping AI analysis")
    
    # Check if VSCode is available for deeper analysis
    if not args.no_ai:
        VSCODE_path = _detect_tool("code", "VSCODE_CLI_PATH")
        if VSCODE_path:
            print("\n🤖 VSCode available for deeper analysis...")
            vscode_result = vscode_quick_analysis(repo_path, vscode_path=VSCODE_path)
            _display_vscode_results(vscode_result)
        else:
            print("\n🤖 VSCode not detected - skipping AI analysis")
    
    # Final safety recommendation
    print("\n" + "="*60)
    _display_final_recommendation(result)
    print("="*60 + "\n")
    
    # Exit code based on safety
    if not result.get("safe", True):
        return 1
    return 0


def _display_scan_results(result: Dict[str, Any]):
    """Display the built-in scan results."""
    print(f"Risk Level: {result.get('risk_level', 'unknown')}")
    print(f"Safe to pull: {result.get('safe', True)}")
    print(f"Total findings: {result.get('total_findings', 0)}")
    print(f"  - Critical: {result.get('critical', 0)}")
    print(f"  - High: {result.get('high', 0)}")
    print(f"  - Medium: {result.get('medium', 0)}")
    print(f"  - Low: {result.get('low', 0)}")
    
    if result.get("findings"):
        print("\nFindings:")
        for finding in result.get("findings", [])[:10]:  # Show first 10
            severity_emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}
            emoji = severity_emoji.get(finding.get("severity", "low"), "⚪")
            message = finding.get("message", "Unknown finding")
            file_path = finding.get("file_path", "")
            if file_path:
                message += f" ({file_path})"
            print(f"  {emoji} {message}")
    
    if result.get("summary"):
        print(f"\nSummary: {result.get('summary')}")


def _display_claude_results(result: Dict[str, Any]):
    """Display Claude Code analysis results."""
    print(f"\nClaude Code Analysis:")
    print(f"  Risk Level: {result.get('risk_level', 'unknown')}")
    print(f"  Recommendation: {result.get('recommendation', 'unknown')}")
    print(f"  Confidence: {result.get('confidence', 'N/A')}")
    
    findings = result.get("findings", [])
    if findings:
        print(f"  Findings ({len(findings)}):")
        for f in findings[:5]:
            msg = f.get("message", "Unknown")
            ftype = f.get("type", "unknown")
            sev = f.get("severity", "unknown")
            print(f"    - [{ftype}] {sev}: {msg}")
    
    if result.get("error"):
        print(f"  Error: {result.get('error')}")


def _display_codex_results(result: Dict[str, Any]):
    """Display CodeX analysis results."""
    print(f"\nCodeX Analysis:")
    print(f"  Risk Level: {result.get('risk_level', 'unknown')}")
    print(f"  Recommendation: {result.get('recommendation', 'unknown')}")
    print(f"  Confidence: {result.get('confidence', 'N/A')}")
    
    findings = result.get("findings", [])
    if findings:
        print(f"  Findings ({len(findings)}):")
        for f in findings[:5]:
            msg = f.get("message", "Unknown")
            ftype = f.get("type", "unknown")
            sev = f.get("severity", "unknown")
            print(f"    - [{ftype}] {sev}: {msg}")
    
    if result.get("error"):
        print(f"  Error: {result.get('error')}")


def _display_vscode_results(result: Dict[str, Any]):
    """Display VSCode analysis results."""
    print(f"\nVSCode Analysis:")
    print(f"  Risk Level: {result.get('risk_level', 'unknown')}")
    print(f"  Recommendation: {result.get('recommendation', 'unknown')}")
    print(f"  Confidence: {result.get('confidence', 'N/A')}")
    
    findings = result.get("findings", [])
    if findings:
        print(f"  Findings ({len(findings)}):")
        for f in findings[:5]:
            msg = f.get("message", "Unknown")
            ftype = f.get("type", "unknown")
            sev = f.get("severity", "unknown")
            print(f"    - [{ftype}] {sev}: {msg}")
    
    if result.get("error"):
        print(f"  Error: {result.get('error')}")


def _display_final_recommendation(result: Dict[str, Any]):
    """Display the final safety recommendation."""
    risk_level = result.get("risk_level", "unknown")
    safe = result.get("safe", True)
    total_findings = result.get("total_findings", 0)
    
    if not safe or risk_level in ("critical", "high"):
        print("⚠️  SAFETY RECOMMENDATION: Do NOT pull this repository without thorough review")
        if risk_level == "critical":
            print("   ❌ Critical security risks detected - recommended to avoid")
        elif risk_level == "high":
            print("   ❌ High severity issues found - requires code review before pulling")
    elif risk_level == "medium" and total_findings > 0:
        print("⚠️  SAFETY RECOMMEND: Proceed with caution. Review all findings before pulling")
    elif risk_level == "medium":
        print("✅ SAFETY RECOMMENDATION: Repository appears safe but proceed with normal caution")
    else:
        print("✅ SAFETY RECOMMENDATION: Repository appears safe to pull")
    
    # Show AI analysis recommendations if available
    ai_recs = []
    if result.get("claude_recommendation"):
        ai_recs.append(f"Claude: {result['claude_recommendation']}")
    if result.get("codex_recommendation"):
        ai_recs.append(f"CodeX: {result['codex_recommendation']}")
    if result.get("vscode_recommendation"):
        ai_recs.append(f"VSCode: {result['vscode_recommendation']}")
    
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
    result = quick_scan(repo_path)
    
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
        "--claude-only",
        action="store_true",
        help="Only use Claude Code for analysis",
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
