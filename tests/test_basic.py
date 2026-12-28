"""Basic tests for git-safe-pull package."""
import sys
import os
from pathlib import Path

# Add the project to the path
sys.path.insert(0, str(Path(__file__).parent.parent))

def test_imports():
    """Test that all modules can be imported."""
    from git_safe_pull import __version__, __description__
    from git_safe_pull.scanners.malware_scanner import MalwareScanner, quick_scan, ScanResult, Finding
    from git_safe_pull.scanners.repo_scanner import RepositoryScanner, scan_repo
    from git_safe_pull.integrations.claude_code import ClaudeCodeIntegration
    from git_safe_pull.integrations.codex_integration import CodeXIntegration
    from git_safe_pull.integrations.vscode_integration import VSCodeIntegration
    from git_safe_pull.scanners.git_integration import GitIntegration, safe_repo_check
    
    print(f"✓ Version: {__version__}")
    print(f"✓ Description: {__description__}")
    return True


def test_scan_result():
    """Test ScanResult functionality."""
    from git_safe_pull.scanners.malware_scanner import ScanResult, Finding
    
    result = ScanResult()
    finding = result.add_finding("test", "medium", "Test finding")
    
    assert result.safe == False
    assert result.risk_level == "medium"
    assert len(result.findings) == 1
    assert finding.message == "Test finding"
    print("✓ ScanResult works correctly")
    return True


def test_quick_scan():
    """Test quick_scan functionality (will use current directory)."""
    from git_safe_pull.scanners.malware_scanner import quick_scan
    
    # Test with current directory
    result = quick_scan(".")
    assert "safe" in result
    assert "risk_level" in result
    assert "total_findings" in result
    print(f"✓ Quick scan works: safe={result['safe']}, risk={result['risk_level']}")
    return True


def test_git_integration():
    """Test GitIntegration basic functionality."""
    from git_safe_pull.scanners.git_integration import GitIntegration, safe_repo_check
    
    # Test with current directory
    result = safe_repo_check(".")
    assert "is_git_repo" in result
    print(f"✓ Git integration works: is_git_repo={result.get('is_git_repo')}")
    return True


def test_repo_scanner():
    """Test RepositoryScanner basic functionality."""
    from git_safe_pull.scanners.repo_scanner import RepositoryScanner
    
    # Test with current directory
    scanner = RepositoryScanner(".")
    # Just test that it can be instantiated
    assert scanner is not None
    print("✓ RepositoryScanner instantiates correctly")
    return True


def main():
    """Run all tests."""
    print("=" * 60)
    print("Git Safe Pull - Basic Tests")
    print("=" * 60)
    print()
    
    tests = [
        test_imports,
        test_scan_result,
        test_quick_scan,
        test_git_integration,
        test_repo_scanner,
    ]
    
    passed = 0
    failed = 0
    
    for test in tests:
        try:
            if test():
                passed += 1
            else:
                print(f"✗ {test.__name__} FAILED")
                failed += 1
        except Exception as e:
            print(f"✗ {test.__name__} ERROR: {e}")
            import traceback
            traceback.print_exc()
            failed += 1
    
    print()
    print("=" * 60)
    print(f"Results: {passed} passed, {failed} failed")
    print("=" * 60)
    
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
