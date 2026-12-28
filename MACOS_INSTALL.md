# Git Safe Pull - macOS Installation Guide

## Prerequisites

### macOS Requirements
- **macOS 12.0+** (Monterey or newer recommended)
- **Python 3.10+** must be installed
- **Git** must be installed (via Homebrew or Xcode Command Line Tools)
- **Terminal** access

## Installation Methods

### Method 1: Using Homebrew + Pip (Recommended)

#### Step 1: Install Homebrew (if not already installed)
```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

#### Step 2: Install Python via Homebrew
```bash
brew install python@3.12
```

#### Step 3: Install git-safe-pull using Pip
```bash
pip3 install git-safe-pull
# Or from source
pip3 install -e /path/to/git-safe-pull
```

#### Step 4: Verify Installation
```bash
git-safe-pull --version
# Should output: git-safe-pull 1.0.0
```

#### Step 5: Add to PATH (if needed)
If the command is not found, add Python to your PATH:
```bash
# Add to ~/.zshrc or ~/.bash_profile
echo 'export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"' >> ~/.zshrc
# Or for bash:
echo 'export PATH="/usr/local/bin:$PATH"' >> ~/.bash_profile

# Reload the shell config
source ~/.zshrc
# Or: source ~/.bash_profile
```

#### Step 5: Install Xcode Command Line Tools (if git not found)
```bash
xcode-select --install
```

### Method 2: Using PyPI Directly

```bash
# Install using pip
pip3 install git-safe-pull

# Or upgrade
pip3 install --upgrade git-safe-pull
```

### Method 3: Using uv (Modern Python Package Manager)

```bash
# Install uv if not already installed
brew install uv

# Install git-safe-pull
uv tool install git-safe-pull

# Or from source
cd /path/to/git-safe-pull
uv tool install --editable .
```

### Method 4: Using pipx (Isolated Python Environments)

```bash
pipx install git-safe-pull

# To update
pipx upgrade git-safe-pull

# To use
git-safe-pull
```

## Post-Installation Configuration

### 1. Set Up AI Tool Integrations (Optional)

#### Claude Code
```bash
# Set the environment variable for Claude Code CLI
export ANTHROPIC_CLI_PATH="/path/to/cli"

# Or add to your shell profile (~/.zshrc or ~/.bash_profile)
echo 'export ANTHROPIC_CLI_PATH="/path/to/cli"' >> ~/.zshrc
```

#### CodeX
```bash
export CODEX_CLI_PATH="/path/to/cli"

# Or add to your shell profile
echo 'export CODEX_CLI_PATH="/path/to/cli"' >> ~/.zshrc
```

#### VSCode
```bash
export VSCODE_CLI_PATH="/path/to/cli"

# Or add to your shell profile
echo 'export VSCODE_CLI_PATH="/path/to/cli"' >> ~/.zshrc
```

### 2. Run Your First Scan

```bash
# Scan a remote repository
git-safe-pull scan https://github.com/user/repository.git

# Quick scan a local repository
git-safe-pull quick /Users/username/repositories/my-repo

# Check integrations
git-safe-pull integrate
```

### 3. First-Time Usage Tips

#### Scanning a Remote Repository
```bash
git-safe-pull scan https://github.com/user/repository.git
```

#### Scanning a Local Repository
```bash
git-safe-pull quick /Users/username/repositories/my-repo
```

#### Using with AI Agents
Before pointing Claude Code, CodeX, or VSCode at an untrusted repository:

1. **Always run `git-safe-pull scan` first**
2. **Review all findings** before proceeding
3. **Use AI tool integrations** only if you trust the repository
4. **Consider running in a container** for highly sensitive repositories

## Security Checklist for macOS Users

### Before Pulling Any Repository:
- [ ] Run `git-safe-pull quick <repo>` for basic scan
- [ ] Run `git-safe-pull scan <repo>` for comprehensive scan
- [ ] Review all findings and recommendations
- [ ] Check for suspicious `.gitmodules` entries
- [ ] Inspect `package.json`, `pyproject.toml`, `Makefile` for suspicious scripts
- [ ] Check `.github/workflows/` for malicious actions
- [ ] Verify no hidden Unicode characters in `.md` or dotfiles
- [ ] Run in a container or VM for high-risk repositories

### Recommended Workflow:
1. **Scan first** - Always run `git-safe-pull scan` before cloning
2. **Review findings** - Read all security reports
3. **Use containment** - Run untrusted code in a Docker container or VM
4. **Egress filtering** - Monitor outbound network connections
5. **Credential rotation** - Rotate any credentials that may have been exposed

## Troubleshooting

### Common Issues

#### "git-safe-pull is not recognized as a command"
- **Solution**: Ensure Python is in your PATH and shell config is reloaded
- **Fix**: Run `source ~/.zshrc` (or `source ~/.bash_profile`) and verify Python path

#### "Module not found" errors
- **Solution**: Install missing dependencies or use correct Python version
- **Fix**: `pip3 install -e .` from the project directory, ensure Python 3.10+

#### AI tool not detected
- **Solution**: Set the appropriate environment variable
- **Fix**: Add `export ANTHROPIC_CLI_PATH="/path/to/cli"` to `~/.zshrc`

#### Scan takes too long
- **Solution**: This is normal for comprehensive scans
- **Fix**: Use `git-safe-pull quick` for faster, basic scanning

## Uninstallation

```bash
# Using pip
pip3 uninstall git-safe-pull

# Using pipx
pipx uninstall git-safe-pull

# Or remove the source directory
rm -rf /path/to/git-safe-pull

# Clean up shell config (optional)
# Remove lines added to ~/.zshrc or ~/.bash_profile
```

## Need Help?

- **Documentation**: https://github.com/thhakurdaya/Pre-pull-gitRepoSecurity
- **Issues**: https://github.com/thhakurdaya/Pre-pull-gitRepoSecurity/issues
- **Security Questions**: Review the AI coding agent security best practices
