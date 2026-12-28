# Git Safe Pull - Windows Installation Guide

## Prerequisites

### Windows 10/11 Requirements
- **Python 3.10+** must be installed
- **Git for Windows** must be installed and added to PATH
- **Windows PowerShell** or **Command Prompt** with admin rights (optional, for system-wide installation)

## Installation Methods

### Method 1: Using Pip (Recommended)

#### Step 1: Install Python
1. Download Python from: https://www.python.org/downloads/windows/
2. **Important**: Check the box "Add Python to PATH" during installation
3. Run the installer and select "Customize installation"
4. Ensure `pip` and `tcl/tk` are selected for installation

#### Step 2: Open PowerShell or Command Prompt
```powershell
# Open PowerShell as administrator
pwsh
# Or open Command Prompt
cmd
```

#### Step 3: Install git-safe-pull
```powershell
pip install git-safe-pull
# Or from source
pip install -e "C:\path\to\git-safe-pull"
```

#### Step 4: Verify Installation
```powershell
git-safe-pull --version
# Should output: git-safe-pull 1.0.0
```

#### Step 5: Add to PATH (if needed)
If `git-safe-pull` command is not found, add Python Scripts to PATH:
1. Find your Python installation: `python -c "import sys; print(sys.executable)"
2. Add: `%APPDATA%\Python\Python312\Scripts` to your System PATH
3. Restart PowerShell/Command Prompt

### Method 2: Manual Installation

#### Step 1: Clone the Repository
```powershell
git clone https://github.com/Panniantong/Agent-Reach.git
# Or use the git-safe-pull repo
git clone https://github.com/thhakurdaya/Pre-pull-gitRepoSecurity.git
```

#### Step 2: Navigate to the Directory
```powershell
cd Pre-pull-gitRepoSecurity
```

#### Step 3: Install in Development Mode
```powershell
pip install -e .
```

#### Step 4: Verify Installation
```powershell
git-safe-pull --version
```

### Method 3: Using uv (Modern Python Package Manager)

```powershell
# Install uv if not already installed
pip install uv

# Install git-safe-pull
uv tool install git-safe-pull

# Or from source
uv tool install --editable .  # From git-safe-pull directory
```

## Post-Installation Configuration

### 1. Set Up AI Tool Integrations (Optional)

#### Claude Code
```powershell
# Set the environment variable for Claude Code CLI
$env:ANTHROPIC_CLI_PATH="C:\path\to\claude-code.exe"

# Or add to your profile
Set-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" -Name "ANTHROPIC_CLI_PATH" -Value "C:\path\to\claude-code.exe"
```

#### CodeX
```powershell
$env:CODEX_CLI_PATH="C:\path\to\codex.exe"

# Or add to your profile
Set-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" -Name "CODEX_CLI_PATH" -Value "C:\path\to\codex.exe"
```

#### VSCode
```powershell
$env:VSCODE_CLI_PATH="C:\path\to\code.exe"

# Or add to your profile
Set-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" -Name "VSCODE_CLI_PATH" -Value "C:\path\to\code.exe"
```

### 2. Run Your First Scan

```powershell
# Scan a git repository
git-safe-pull scan https://github.com/user/repository.git

# Quick scan
git-safe-pull quick /path/to/local/repo

# Check integrations
git-safe-pull integrate
```

### 3. First-Time Usage Tips

#### Scanning a Remote Repository
```powershell
git-safe-pull scan https://github.com/user/repository.git
```

#### Scanning a Local Repository
```powershell
git-safe-pull quick C:\Users\username\repositories\my-repo
```

#### Using with AI Agents
Before pointing Claude Code, CodeX, or VSCode at an untrusted repository:

1. **Always run `git-safe-pull scan` first**
2. **Review all findings** before proceeding
3. **Use AI tool integrations** only if you trust the repository
4. **Consider running in a container** for highly sensitive repositories

## Security Checklist for Windows Users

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

#### "git-safe-pull is not recognized as an internal or external command"
- **Solution**: Ensure PythonScripts is in your PATH
- **Fix**: Add `C:\Users\<YourUser>\AppData\Roaming\Python\Python312\Scripts` to System PATH

#### "Module not found" errors
- **Solution**: Install missing dependencies
- **Fix**: `pip install -e .` from the project directory

#### AI tool not detected
- **Solution**: Set the appropriate environment variable
- **Fix**: Set `ANTHROPIC_CLI_PATH`, `CODEX_CLI_PATH`, or `VSCODE_CLI_PATH`

#### Scan takes too long
- **Solution**: This is normal for comprehensive scans
- **Fix**: Use `git-safe-pull quick` for faster, basic scanning

## Uninstallation

```powershell
# Uninstall git-safe-pull
pip uninstall git-safe-pull

# Or remove the source directory
rm -Rf "C:\path\to\git-safe-pull"
```

## Need Help?

- **Documentation**: https://github.com/thhakurdaya/Pre-pull-gitRepoSecurity
- **Issues**: https://github.com/thhakurdaya/Pre-pull-gitRepoSecurity/issues
- **Security Questions**: Review the AI coding agent security best practices
