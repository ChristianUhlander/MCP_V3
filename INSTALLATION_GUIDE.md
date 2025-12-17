# Aircrack-ng & Hashcat MCP Server Integration
## Complete Installation and Integration Guide

## 📦 Package Contents

Your complete integration package includes:

1. **aircrack_tools.py** - Aircrack-ng suite wrapper with all wireless testing functions
2. **hashcat_tools.py** - Hashcat wrapper with password cracking functions
3. **mcp_integration.py** - MCP server integration layer with tool registry
4. **test_suite.py** - Comprehensive test suite to validate installation
5. **quick_reference.py** - Quick reference guide with common operations
6. **README.md** - Full documentation with examples and workflows

## 🚀 Quick Start Installation

### Step 1: Install Required Tools

```bash
# Update package list
sudo apt update

# Install aircrack-ng suite
sudo apt install aircrack-ng -y

# Install hashcat
sudo apt install hashcat -y

# Install wordlists (optional but recommended)
sudo apt install wordlists -y

# Unzip rockyou wordlist
sudo gunzip /usr/share/wordlists/rockyou.txt.gz

# Install hash identification tool (optional)
sudo apt install hashid -y
```

### Step 2: Verify Installation

```bash
# Run the test suite
python3 test_suite.py
```

This will check:
- ✓ All aircrack-ng tools are installed
- ✓ Hashcat is installed and working
- ✓ Wordlists are available
- ✓ GPU detection (if applicable)
- ✓ Wireless interfaces available
- ✓ File creation permissions

### Step 3: Integration with Your MCP Server

There are several ways to integrate these tools:

#### Option A: Direct Import (Simplest)

```python
# In your existing MCP server file
from aircrack_tools import (
    aircrack_start_monitor,
    aircrack_scan_networks,
    aircrack_crack_password
)
from hashcat_tools import (
    hashcat_dictionary_attack,
    hashcat_brute_force,
    hashcat_get_cracked
)

# Your existing MCP server code...
```

#### Option B: Use the Integration Layer

```python
# Import the complete tool registry
from mcp_integration import MCP_TOOLS

# Register tools with your MCP server
for tool_name, tool_config in MCP_TOOLS.items():
    register_mcp_tool(
        name=tool_name,
        function=tool_config["function"],
        description=tool_config["description"],
        parameters=tool_config["parameters"],
        tags=tool_config["tags"]
    )
```

#### Option C: FastAPI Endpoints

```python
from fastapi import FastAPI
from aircrack_tools import *
from hashcat_tools import *

app = FastAPI()

@app.post("/wireless/scan")
async def scan_networks(interface: str, duration: int = 60):
    return aircrack_scan_networks(interface, duration=duration)

@app.post("/hashcat/crack")
async def crack_hashes(hash_file: str, wordlist: str, hash_type: int = 0):
    return hashcat_dictionary_attack(hash_file, wordlist, hash_type)
```

## 📋 Function Reference

### Aircrack-ng Functions Available

| Function | Purpose | Use Case |
|----------|---------|----------|
| `aircrack_start_monitor()` | Enable monitor mode | Required before packet capture |
| `aircrack_stop_monitor()` | Disable monitor mode | Cleanup after testing |
| `aircrack_scan_networks()` | Scan for networks | Network discovery |
| `aircrack_deauth_attack()` | Send deauth packets | Force handshake capture |
| `aircrack_crack_password()` | Crack WPA/WPA2 | Password recovery |
| `aircrack_health_check()` | Verify installation | Diagnostics |

### Hashcat Functions Available

| Function | Purpose | Use Case |
|----------|---------|----------|
| `hashcat_dictionary_attack()` | Dictionary-based cracking | Most common approach |
| `hashcat_brute_force()` | Mask-based cracking | Short/pattern passwords |
| `hashcat_get_cracked()` | Retrieve results | Get cracked passwords |
| `hashcat_identify_hash()` | Identify hash type | Unknown hash analysis |
| `hashcat_performance_test()` | Benchmark system | Performance testing |
| `hashcat_health_check()` | Verify installation | Diagnostics |

## 🎯 Example Usage

### Example 1: WPA2 Handshake Capture

```python
from aircrack_tools import *

# 1. Start monitor mode
aircrack_start_monitor("wlan0")

# 2. Scan for target
scan = aircrack_scan_networks(
    interface="wlan0mon",
    duration=30,
    output_file="scan"
)

# 3. Capture handshake
capture = aircrack_scan_networks(
    interface="wlan0mon",
    channel=6,
    output_file="handshake",
    duration=120
)

# 4. Force handshake with deauth
aircrack_deauth_attack(
    interface="wlan0mon",
    bssid="AA:BB:CC:DD:EE:FF",
    count=10
)

# 5. Crack password
result = aircrack_crack_password(
    capture_file="handshake-01.cap",
    wordlist="/usr/share/wordlists/rockyou.txt",
    bssid="AA:BB:CC:DD:EE:FF"
)

if result.get("key_found"):
    print(f"Password: {result['key']}")

# 6. Cleanup
aircrack_stop_monitor("wlan0mon")
```

### Example 2: NTLM Hash Cracking

```python
from hashcat_tools import *

# Dictionary attack on NTLM hashes
result = hashcat_dictionary_attack(
    hash_file="ntlm_hashes.txt",
    wordlist="/usr/share/wordlists/rockyou.txt",
    hash_type=1000,  # NTLM
    output_file="cracked.txt"
)

# Get cracked passwords
cracked = hashcat_get_cracked("ntlm_hashes.txt", hash_type=1000)

for entry in cracked["cracked_passwords"]:
    print(f"{entry['hash']} : {entry['plaintext']}")
```

## 🔧 MCP Server Integration Examples

### Adding to Existing Kali MCP Server

If you already have a Kali MCP server running, add these tools to your existing tool registry:

```python
# In your existing server.py or main MCP file

from aircrack_tools import (
    aircrack_start_monitor,
    aircrack_stop_monitor,
    aircrack_scan_networks,
    aircrack_deauth_attack,
    aircrack_crack_password,
    aircrack_health_check
)

from hashcat_tools import (
    hashcat_dictionary_attack,
    hashcat_brute_force,
    hashcat_get_cracked,
    hashcat_identify_hash,
    hashcat_performance_test,
    hashcat_health_check
)

# Add to your tool registry
TOOLS.update({
    "kali_mcp:aircrack_start_monitor": aircrack_start_monitor,
    "kali_mcp:aircrack_scan_networks": aircrack_scan_networks,
    "kali_mcp:aircrack_deauth_attack": aircrack_deauth_attack,
    "kali_mcp:aircrack_crack_password": aircrack_crack_password,
    "kali_mcp:hashcat_dictionary_attack": hashcat_dictionary_attack,
    "kali_mcp:hashcat_brute_force": hashcat_brute_force,
    "kali_mcp:hashcat_get_cracked": hashcat_get_cracked,
})
```

## 📊 Testing Your Installation

Run the comprehensive test suite:

```bash
python3 test_suite.py
```

Expected output:
```
======================================================================
AIRCRACK-NG AND HASHCAT MCP INTEGRATION TEST SUITE
======================================================================

[Testing Aircrack-ng Installation]
[Testing Hashcat Installation]
[Testing Hash Identification]
...

======================================================================
TEST RESULTS
======================================================================
✓ PASS - Aircrack-ng Suite Installation
✓ PASS - Hashcat Installation
✓ PASS - Identify MD5 hash
...

----------------------------------------------------------------------
Total: 15 | Passed: 15 | Failed: 0
======================================================================
```

## 🔐 Security & Legal Considerations

### CRITICAL: Authorization Required

**NEVER use these tools without explicit written authorization:**

1. ✓ Obtain written permission from system/network owner
2. ✓ Define clear scope of testing
3. ✓ Respect time windows and constraints
4. ✓ Document all activities
5. ✓ Secure sensitive data appropriately

### Legal Framework

- Computer Fraud and Abuse Act (CFAA) - US
- Computer Misuse Act - UK
- Similar laws exist in most jurisdictions
- Violation can result in criminal charges

### Professional Use

These tools are designed for:
- ✓ Authorized penetration testing
- ✓ Red team operations
- ✓ Security audits
- ✓ Research and education
- ✓ Network administration (own networks)

## 📚 Additional Resources

### Documentation
- Full README.md with detailed examples
- quick_reference.py with common patterns
- Inline code documentation in all modules

### Common Hash Types
Refer to `hashcat_tools.py` for complete list:
- MD5: 0
- NTLM: 1000
- SHA256: 1400
- WPA/WPA2: 2500
- NetNTLMv2: 5600

### Wordlists
Default locations:
- `/usr/share/wordlists/rockyou.txt`
- `/usr/share/wordlists/dirb/common.txt`
- Custom wordlists in project directory

### Rules Files
Hashcat rules for password mangling:
- `/usr/share/hashcat/rules/best64.rule`
- `/usr/share/hashcat/rules/d3ad0ne.rule`

## 🆘 Troubleshooting

### Aircrack-ng Issues

**Monitor mode won't start:**
```bash
sudo airmon-ng check kill
sudo systemctl restart NetworkManager
sudo airmon-ng start wlan0
```

**No wireless interface:**
- Ensure wireless adapter is connected
- Check adapter supports monitor mode
- Use external USB WiFi adapter if needed

### Hashcat Issues

**GPU not detected:**
```bash
# Install OpenCL
sudo apt install ocl-icd-libopencl1

# For NVIDIA
sudo apt install nvidia-driver nvidia-cuda-toolkit

# Verify
hashcat -I
```

**Out of memory:**
- Reduce wordlist size
- Use `-w 2` for lower workload
- Process in smaller chunks

## 🎓 Learning Path

1. **Start with Testing**: Run test_suite.py
2. **Read Documentation**: Review README.md
3. **Try Examples**: Use quick_reference.py examples
4. **Experiment Safely**: Test on own networks only
5. **Understand Tools**: Read source code comments
6. **Professional Use**: Obtain certifications (OSCP, CEH, etc.)

## 💡 Pro Tips

1. **Performance**: Use GPU acceleration when possible
2. **Efficiency**: Start with dictionary attacks before brute-force
3. **Organization**: Use session names for long-running cracks
4. **Documentation**: Log all commands and results
5. **OPSEC**: Sanitize outputs before sharing
6. **Verification**: Always verify tool installation first

## 📞 Support

For issues with:
- **Aircrack-ng**: https://www.aircrack-ng.org/
- **Hashcat**: https://hashcat.net/forum/
- **Integration**: Review mcp_integration.py

## ✅ Final Checklist

Before using in production:

- [ ] All tools installed (test_suite.py passes)
- [ ] Written authorization obtained
- [ ] Scope clearly defined
- [ ] Backup systems in place
- [ ] Logging configured
- [ ] Team trained on tools
- [ ] Legal review completed
- [ ] Insurance coverage verified

---

**Remember: With great power comes great responsibility. Use these tools ethically and legally.**

Version: 1.0
Created for: Professional Red Team Operations
Last Updated: 2024
