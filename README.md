# Git Safe Pull

Pre-pull security scanner for git repositories.

## Overview

**git-safe-pull** is a command-line tool that scans git repositories before they are pulled into a local system, protecting against malicious code, crawlers, and other security risks.

## Installation

```bash
pip install git-safe-pull
```

Or install from the source:

```bash
cd git-safe-pull
pip install -e .
```

## Quick Start

### Scan a repository

```bash
# Comprehensive scan with AI analysis
git-safe-pull scan https://github.com/user/repo.git

# Quick built-in scan only
git-safe-pull quick /path/to/local/repo
```

### Check integrations

```bash
git-safe-pull integrate
```

## Scanning Features

### Built-in Security Checks

- **Malware pattern detection** - Identifies known malware imports and patterns
- **Crawler/spider detection** - Flags repositories designed as web crawlers
- **Code injection scanning** - Detects exec(), eval(), subprocess, and other risky patterns
- **Obfuscated code analysis** - Finds base64, zlib.decompress, and similar patterns
- **Data exfiltration detection** - Identifies potential data theft patterns
- **Remote source analysis** - Checks remote repository URLs for suspicious TLDs
- **Commit message analysis** - Scans for suspicious commit messages

### AI Tool Integrations

- **Claude Code** - Deep security analysis via Anthropic's CLI
- **CodeX** - Code security assessment via OpenAI's CodeX
- **VSCode** - Security analysis via VSCode CLI

## Output Format

The scanner outputs JSON with safety assessment:

```json
{
  "risk_level": "low|medium|high|critical",
  "safe": true|false,
  "total_findings": 5,
  "critical": 0,
  "high": 2,
  "medium": 1,
  "low": 2,
  "summary": "1 critical issue; 2 high severity issues found.",
  "findings": [
    {
      "id": "import_1",
      "category": "import",
      "severity": "high",
      "message": "Suspicious import: subprocess",
      "file_path": "src/main.py",
      "type": "import"
    }
  ]
}
```

## Commands

| Command | Description |
|---|---|
| `git-safe-pull scan <repo>` | Comprehensive scan with AI analysis |
| `git-safe-pull quick <repo>` | Quick built-in scan only |
| `git-safe-pull integrate` | Show available AI tool integrations |
| `git-safe-pull --version` | Show version |

## Exit Codes

- `0` - Repository appears safe to pull
- `1` - Security risks detected, review recommended

## AI Integration

The tool can integrate with major AI coding assistants for deeper analysis:

- **Claude Code** - Requires `ANTHROPIC_CLI_PATH` environment variable
- **CodeX** - Requires `CODEX_CLI_PATH` environment variable  
- **VSCode** - Requires `VSCODE_CLI_PATH` environment variable

When available, these tools provide enhanced security analysis with higher confidence.

## Safety Recommendations

Based on findings:

- **Critical** ❌ - Do NOT pull this repository
- **High** ❌ - Do not pull without thorough code review
- **Medium** ⚠️ - Proceed with caution, review all findings
- **Low** ✅ - Repository appears safe to pull

## License

MIT

## Security Philosophy

> **Better to miss a good repo than to pull a malicious one.**

This tool prioritizes security over convenience, ensuring that every git repository is vetted before being added to your local system.
