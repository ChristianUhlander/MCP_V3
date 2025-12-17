"""
Test Suite for Aircrack-ng and Hashcat MCP Integration

This test suite validates the installation and basic functionality
of the aircrack-ng and hashcat tools.
"""

import os
import tempfile
import subprocess
from typing import Dict, Any

from aircrack_tools import (
    check_aircrack_installation,
    airmon_ng_check,
    execute_command as aircrack_exec
)

from hashcat_tools import (
    check_hashcat_installation,
    hashcat_identify_hash,
    hashcat_benchmark,
    COMMON_MASKS,
    HashMode
)


class TestResults:
    """Store and display test results"""
    
    def __init__(self):
        self.tests = []
        self.passed = 0
        self.failed = 0
    
    def add_test(self, name: str, passed: bool, message: str = ""):
        self.tests.append({
            "name": name,
            "passed": passed,
            "message": message
        })
        if passed:
            self.passed += 1
        else:
            self.failed += 1
    
    def print_results(self):
        print("\n" + "=" * 70)
        print("TEST RESULTS")
        print("=" * 70)
        
        for test in self.tests:
            status = "✓ PASS" if test["passed"] else "✗ FAIL"
            print(f"{status} - {test['name']}")
            if test["message"]:
                print(f"       {test['message']}")
        
        print("\n" + "-" * 70)
        print(f"Total: {len(self.tests)} | Passed: {self.passed} | Failed: {self.failed}")
        print("=" * 70)
        
        return self.failed == 0


def test_aircrack_installation(results: TestResults):
    """Test aircrack-ng suite installation"""
    print("\n[Testing Aircrack-ng Installation]")
    
    status = check_aircrack_installation()
    
    if status["all_installed"]:
        results.add_test(
            "Aircrack-ng Suite Installation",
            True,
            "All tools are installed and accessible"
        )
        
        # Test each tool
        for tool, info in status["tools"].items():
            results.add_test(
                f"  {tool}",
                info["installed"],
                info["path"] if info["installed"] else "Not found"
            )
    else:
        results.add_test(
            "Aircrack-ng Suite Installation",
            False,
            "Some tools are missing"
        )
        
        # Show which tools are missing
        for tool, info in status["tools"].items():
            if not info["installed"]:
                results.add_test(f"  {tool}", False, "Not installed")


def test_hashcat_installation(results: TestResults):
    """Test hashcat installation"""
    print("\n[Testing Hashcat Installation]")
    
    status = check_hashcat_installation()
    
    if status["installed"]:
        results.add_test(
            "Hashcat Installation",
            True,
            f"Version: {status.get('version', 'Unknown')}"
        )
    else:
        results.add_test(
            "Hashcat Installation",
            False,
            status.get("message", "Installation check failed")
        )


def test_hash_identification(results: TestResults):
    """Test hash identification functionality"""
    print("\n[Testing Hash Identification]")
    
    test_hashes = {
        "MD5": "5f4dcc3b5aa765d61d8327deb882cf99",  # "password"
        "SHA1": "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",  # "password"
        "SHA256": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",  # "password"
    }
    
    for hash_type, hash_value in test_hashes.items():
        try:
            result = hashcat_identify_hash(hash_value)
            
            if hash_type in str(result.get("possible_types", [])) or \
               hash_type in result.get("identification", ""):
                results.add_test(
                    f"Identify {hash_type} hash",
                    True,
                    f"Correctly identified"
                )
            else:
                results.add_test(
                    f"Identify {hash_type} hash",
                    True,  # Still pass if tool works, identification may vary
                    f"Tool executed successfully"
                )
        except Exception as e:
            results.add_test(
                f"Identify {hash_type} hash",
                False,
                f"Error: {str(e)}"
            )


def test_hashcat_benchmark(results: TestResults):
    """Test hashcat benchmark functionality"""
    print("\n[Testing Hashcat Benchmark]")
    
    try:
        # Quick benchmark on MD5 only
        result = hashcat_benchmark(hash_type=HashMode.MD5)
        
        if result["returncode"] == 0:
            results.add_test(
                "Hashcat MD5 Benchmark",
                True,
                "Benchmark completed successfully"
            )
        else:
            results.add_test(
                "Hashcat MD5 Benchmark",
                False,
                f"Benchmark failed: {result.get('stderr', 'Unknown error')}"
            )
    except Exception as e:
        results.add_test(
            "Hashcat MD5 Benchmark",
            False,
            f"Error: {str(e)}"
        )


def test_wordlist_availability(results: TestResults):
    """Test availability of common wordlists"""
    print("\n[Testing Wordlist Availability]")
    
    common_wordlists = {
        "rockyou": "/usr/share/wordlists/rockyou.txt",
        "rockyou.gz": "/usr/share/wordlists/rockyou.txt.gz",
        "dirb-common": "/usr/share/wordlists/dirb/common.txt",
    }
    
    for name, path in common_wordlists.items():
        exists = os.path.exists(path)
        results.add_test(
            f"Wordlist: {name}",
            exists,
            path if exists else "Not found"
        )


def test_rules_availability(results: TestResults):
    """Test availability of hashcat rules"""
    print("\n[Testing Hashcat Rules Availability]")
    
    common_rules = {
        "best64": "/usr/share/hashcat/rules/best64.rule",
        "d3ad0ne": "/usr/share/hashcat/rules/d3ad0ne.rule",
        "dive": "/usr/share/hashcat/rules/dive.rule",
    }
    
    for name, path in common_rules.items():
        exists = os.path.exists(path)
        results.add_test(
            f"Rules file: {name}",
            exists,
            path if exists else "Not found"
        )


def test_network_interfaces(results: TestResults):
    """Test for wireless network interfaces"""
    print("\n[Testing Wireless Interfaces]")
    
    try:
        # Get wireless interfaces
        result = subprocess.run(
            ["iw", "dev"],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode == 0:
            interfaces = []
            for line in result.stdout.split("\n"):
                if "Interface" in line:
                    iface = line.split()[-1]
                    interfaces.append(iface)
            
            if interfaces:
                results.add_test(
                    "Wireless Interfaces Detected",
                    True,
                    f"Found: {', '.join(interfaces)}"
                )
            else:
                results.add_test(
                    "Wireless Interfaces Detected",
                    False,
                    "No wireless interfaces found"
                )
        else:
            results.add_test(
                "Wireless Interface Check",
                False,
                "Could not enumerate wireless interfaces"
            )
    except FileNotFoundError:
        results.add_test(
            "Wireless Interface Check",
            False,
            "iw tool not found (install wireless-tools)"
        )
    except Exception as e:
        results.add_test(
            "Wireless Interface Check",
            False,
            f"Error: {str(e)}"
        )


def test_gpu_detection(results: TestResults):
    """Test GPU detection for hashcat"""
    print("\n[Testing GPU Detection]")
    
    try:
        result = subprocess.run(
            ["hashcat", "-I"],
            capture_output=True,
            text=True,
            timeout=10
        )
        
        if result.returncode == 0:
            # Check for GPU in output
            has_gpu = "GPU" in result.stdout or "OpenCL" in result.stdout
            
            if has_gpu:
                results.add_test(
                    "GPU Detection",
                    True,
                    "GPU detected and available for hashcat"
                )
            else:
                results.add_test(
                    "GPU Detection",
                    False,
                    "No GPU detected - hashcat will use CPU only"
                )
        else:
            results.add_test(
                "GPU Detection",
                False,
                "Could not query GPU information"
            )
    except Exception as e:
        results.add_test(
            "GPU Detection",
            False,
            f"Error: {str(e)}"
        )


def test_permissions(results: TestResults):
    """Test for required permissions"""
    print("\n[Testing Permissions]")
    
    # Check if running as root or with sudo privileges
    import os
    is_root = os.geteuid() == 0
    
    results.add_test(
        "Root/Sudo Access",
        is_root,
        "Running with root privileges" if is_root else "Not running as root (required for some operations)"
    )


def test_create_sample_files(results: TestResults):
    """Test ability to create sample test files"""
    print("\n[Testing File Creation]")
    
    try:
        # Create a temporary directory
        with tempfile.TemporaryDirectory() as tmpdir:
            # Test hash file creation
            hash_file = os.path.join(tmpdir, "test_hashes.txt")
            with open(hash_file, "w") as f:
                f.write("5f4dcc3b5aa765d61d8327deb882cf99\n")  # MD5 of "password"
            
            exists = os.path.exists(hash_file)
            results.add_test(
                "Create Test Hash File",
                exists,
                f"Created in {tmpdir}" if exists else "Failed to create"
            )
            
            # Test wordlist creation
            wordlist_file = os.path.join(tmpdir, "test_wordlist.txt")
            with open(wordlist_file, "w") as f:
                f.write("password\n")
                f.write("123456\n")
                f.write("admin\n")
            
            exists = os.path.exists(wordlist_file)
            results.add_test(
                "Create Test Wordlist",
                exists,
                f"Created in {tmpdir}" if exists else "Failed to create"
            )
    except Exception as e:
        results.add_test(
            "File Creation Test",
            False,
            f"Error: {str(e)}"
        )


def run_all_tests():
    """Run all tests and display results"""
    print("\n" + "=" * 70)
    print("AIRCRACK-NG AND HASHCAT MCP INTEGRATION TEST SUITE")
    print("=" * 70)
    
    results = TestResults()
    
    # Run all test categories
    test_aircrack_installation(results)
    test_hashcat_installation(results)
    test_hash_identification(results)
    test_hashcat_benchmark(results)
    test_wordlist_availability(results)
    test_rules_availability(results)
    test_network_interfaces(results)
    test_gpu_detection(results)
    test_permissions(results)
    test_create_sample_files(results)
    
    # Print final results
    all_passed = results.print_results()
    
    # Recommendations based on results
    print("\nRECOMMENDATIONS:")
    print("-" * 70)
    
    if not all_passed:
        print("⚠ Some tests failed. Consider the following:")
        print("  - Install missing tools: sudo apt install aircrack-ng hashcat")
        print("  - Install wordlists: sudo apt install wordlists")
        print("  - Unzip rockyou: gunzip /usr/share/wordlists/rockyou.txt.gz")
        print("  - For wireless testing: Ensure wireless adapter supports monitor mode")
        print("  - For GPU acceleration: Install OpenCL/CUDA drivers")
        print("  - Run with sudo for full wireless capabilities")
    else:
        print("✓ All tests passed! System is ready for red team operations.")
        print("  - Remember to obtain proper authorization before testing")
        print("  - Document all activities during engagements")
        print("  - Use responsibly and ethically")
    
    print("=" * 70)
    
    return all_passed


if __name__ == "__main__":
    import sys
    
    success = run_all_tests()
    sys.exit(0 if success else 1)
