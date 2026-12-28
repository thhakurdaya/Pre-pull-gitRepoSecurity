# Git Safe Pull - Linux Installation Guide

## Prerequisites

### Linux Distribution Requirements
- **Python 3.10+** must be installed
- **Git** must be installed
- **Terminal** with Bash, Zsh, or Fish shell support
- ** pip ** package manager (included with Python)

### Supported Distributions
- Ubuntu 20.04+/22.04+/24.04+
- Debian 11+/12+
- Fedora 35+/36+/37+
- Arch Linux / Manjaro
- CentOS/RHEL 8+/9+

## Installation Methods

### Method 1: Using apt/dnf/dnf (System Python)

#### On Ubuntu/Debian
```bash
# 1. Update package lists
sudo apt update

# 2. Install Python 3 and pip
sudo apt install python3 python3-pip python3-venv -y

# 3. Install git-safe-pull
pip3 install git-safe-pull

# 4. Verify installation
git-safe-pull --version
# Should output: git-safe-pull 1.0.0
```

#### On Fedora
```bash
# 1. Update system
sudo dnf update

# 2. Install Python 3 and pip
sudo dnf install python3 python3-pip -y

# 3. Install git-safe-pull
pip3 install git-safe-pull

# 4. Verify installation
git-safe-pull --version
```

#### On Arch Linux/Manjaro
```bash
# 1. Update system
sudo pacman -Syu

# 2. Install Python 3 and pip (base system)
sudo pacman -S python python-pip

# 3. Install git-safe-pull
pip3 install git-safe-pull

# 4. Verify installation
git-safe-pull --version
```

### Method 2: Using Python Package Manager (pip) Only

```bash
# Ensure pip is available
python3 -m ensurepip --upgrade

# Install git-safe-pull globally
pip3 install --upgrade pip
pip3 install git-safe-pull

# Verify
git-safe-pull --version
```

### Method 3: Using uv (High-Performance Python Installer)

```bash
# Install uv curl -LsSf https://astral.sh/uv/install.sh | sh

# Install git-safe-pull
uv tool install git-safe-pull

# Or from source
uv tool install --editable git-safe-pull
```

### Method 3: Using pipx (Isolated Environments)

```bash
# Install pipx
sudo apt install pipx  # Debian/Ubuntu
# Or: sudo dnf install pipx  # Fedora
# Or: brew install pipx  # macOS (if also on Linux)

# Install git-safe-pull
pipx install git-safe-pull

# To update
pipx upgrade git-safe-pull

# To use
git-safe-pull
```

### Method 4: From Source (Latest Version)

```bash
# 1. Install dependencies
sudo apt install python3-pip git build-essential -y  # Debian/Ubuntu
# Or: sudo dnf install python3-pip git gcc -y  # Fedora
# Or: sudo pacman -S python git base-devel  # Arch

# 2. Clone the repository
git clone https://github.com/thhakurdaya/Pre-pull-gitRepoSecurity.git
cd Pre-pull-gitRepoSecurity

# 2. Install in development mode
pip3 install -e .

# 3. Verify installation
git-safe-pull --version
```

## Post-Installation Configuration

### 1. Set Up AI Tool Integrations (Optional)

#### Claude Code
```bash
# Set the environment variable for Claude Code CLI
export ANTHROPIC_CLI_PATH="/path/to/cli"

# Or add to your shell profile (~/.bashrc, ~/.zshrc, or ~/.config/fish/config.fish)
echo 'export ANTHROPIC_CLI_PATH="/path/to/cli"' >> ~/.bashrc
# Or for zsh:
echo 'export ANTHROPIC_CLI_PATH="/path/to/cli"' >> ~/.zshrc
# Or for fish:
echo 'set -gx ANTHROPIC_CLI_PATH "/path/to/cli"' >> ~/.config/fish/config.fish
```

#### CodeX
```bash
export CODEX_CLI_PATH="/path/to/cli"

# Or add to your shell profile
echo 'export CODEX_CLI_PATH="/path/to/cli"' >> ~/.bashrc
```

#### VSCode
```bash
export VSCODE_CLI_PATH="/path/to/cli"

# Or add to your shell profile
echo 'export VSCODE_CLI_PATH="/path/to/cli"' >> ~/.bashrc
```

### 2. Run Your First Scan

```bash
# Scan a remote repository
git-safe-pull scan https://github.com/user/repository.git

# Quick scan a local repository
git-safe-pull quick /home/username/repositories/my-repo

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
git-safe-pull quick /home/username/repositories/my-repo
```

#### Using with AI Agents
Before pointing Claude Code, CodeX, or VSCode at an untrusted repository:

1. **Always run `git-safe-pull scan` first**
2. **Review all findings** before proceeding
3. **Use AI tool integrations** only if you trust the repository
4. **Consider running in a container** for highly sensitive repositories

## Security Checklist for Linux Users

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
3. **Use containment** - Run untrusted code in a Docker container or KVM VM
4. **Egress filtering** - Monitor outbound network connections (using ufw, firewalld, or nftables)
5. **Credential rotation** - Rotate any credentials that may have been exposed

## Advanced: Docker/Container Integration

For maximum security, run scans inside a container:

```bash
# Pull the git-safe-pull image (if published) or create your own
docker pull your-registry/git-safe-pull:latest

# Or build from Dockerfile
docker build -t git-safe-pull .

# Run scan inside container
docker run --rm -v $(pwd):/repo git-safe-pull scan /repo

# Or with network isolation (recommended for high-risk)
docker run --rm --network=none -v $(pwd):/repo git-safe-pull scan /repo
```

## Troubleshooting

### Common Issues

#### "git-safe-pull: command not found"
- **Solution**: Ensure Python3 and pip are in your PATH
- **Fix**: `which python3` to find Python, then add `~/.local/bin` to PATH if needed
- **Fix**: `export PATH="~/.local/bin:$PATH"` and `source ~/.bashrc`

#### "Permission denied" installing globally
- **Solution**: Use `--user` flag or pipx
- **Fix**: `pip3 install --user git-safe-pull`
- **Or**: `sudo pip3 install git-safe-pull` (not recommended)
- **Or**: Use pipx or uv

#### "Module not found" errors
- **Solution**: Install missing system dependencies
- **Fix**: `sudo apt install python3-dev` or `sudo dnf install python3-devel`
- **Fix**: `pip3 install -r requirements.txt` if requirements file exists

#### AI tool not detected
- **Solution**: Set the appropriate environment variable
- **Fix**: `export ANTHROPIC_CLI_PATH="/path/to/cli"` in `~/.bashrc`

#### Scan takes too long
- **Solution**: Normal for comprehensive scans
- **Fix**: Use `git-safe-pull quick` for faster scanning

## Uninstallation

```bash
# Using pip
pip3 uninstall git-safe-pull

# Using pipx
pipx uninstall git-safe-pull

# From source directory
cd Pre-pull-gitRepoSecurity
pip3 uninstall git-safe-pull

# Clean up (optional)
# Remove from shell config
# grep -v "git-safe-pull" ~/.bashrc > ~/.bashrc.tmp && mv ~/.bashrc.tmp ~/.bashrc
```

## Need Help?

- **Documentation**: https://github.com/thhakurdaya/Pre-pull-gitRepoSecurity
- **Issues**: https://github.com/thhakurdaya/Pre-pull-gitRepoSecurity/issues
- **Security Questions**: Review AI coding agent security best practices for your distribution

## Distribution-Specific Notes

### Ubuntu/Debian
- Requires `python3-pip` package
- May need `build-essential` for building from source
- Virtual environments recommended: `python3 -m venv venv && source venv/bin/activate`

### Fedora
- Python 3 is default
- `pip3` available after `python3-pip` install
- SELinux may require `chcon` for file access in some contexts

### Arch Linux
- `python` and `pip` in base repo
- Use `pipx` for isolated installations
- AUR package may be available: `yay -S python-git-safe-pull`

### NixOS
- Use `nix-shell` or `pip3` in a dev container
- Add to `configuration.nix` if using system-wide install
