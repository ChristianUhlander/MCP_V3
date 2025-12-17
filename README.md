# Aircrack-ng and Hashcat MCP Server Integration

## Overview

This integration adds professional-grade wireless security testing and password cracking capabilities to your Kali MCP server, suitable for authorized red team operations and penetration testing engagements.

## Installation Requirements

### Aircrack-ng Suite
```bash
# Install aircrack-ng suite
sudo apt update
sudo apt install aircrack-ng -y

# Verify installation
aircrack-ng --help
airmon-ng
airodump-ng --help
```

### Hashcat
```bash
# Install hashcat
sudo apt update
sudo apt install hashcat -y

# Verify installation
hashcat --version
hashcat --benchmark
```

### Optional Tools
```bash
# Install hashid for better hash identification
sudo apt install hashid -y

# Install common wordlists
sudo apt install wordlists -y
gunzip /usr/share/wordlists/rockyou.txt.gz
```

## File Structure

```
kali-mcp-server/
├── aircrack_tools.py      # Aircrack-ng wrapper functions
├── hashcat_tools.py        # Hashcat wrapper functions
├── mcp_integration.py      # MCP server integration layer
└── README.md               # This file
```

## Aircrack-ng Functions

### 1. Monitor Mode Management

#### Start Monitor Mode
```python
from aircrack_tools import aircrack_start_monitor

result = aircrack_start_monitor("wlan0")
# Monitor interface created: wlan0mon
```

#### Stop Monitor Mode
```python
from aircrack_tools import aircrack_stop_monitor

result = aircrack_stop_monitor("wlan0mon")
# Monitor mode disabled
```

### 2. Network Scanning

#### Basic Network Scan
```python
from aircrack_tools import aircrack_scan_networks

result = aircrack_scan_networks(
    interface="wlan0mon",
    duration=60,
    output_file="scan_results"
)
# Creates: scan_results-01.cap, scan_results-01.csv
```

#### Channel-Specific Scan
```python
result = aircrack_scan_networks(
    interface="wlan0mon",
    channel=6,
    duration=120,
    output_file="channel6_scan"
)
```

### 3. Deauthentication Attack

```python
from aircrack_tools import aircrack_deauth_attack

# Deauth all clients on AP
result = aircrack_deauth_attack(
    interface="wlan0mon",
    bssid="AA:BB:CC:DD:EE:FF",
    count=10
)

# Deauth specific client
result = aircrack_deauth_attack(
    interface="wlan0mon",
    bssid="AA:BB:CC:DD:EE:FF",
    client="11:22:33:44:55:66",
    count=5
)
```

### 4. Password Cracking

```python
from aircrack_tools import aircrack_crack_password

result = aircrack_crack_password(
    capture_file="handshake.cap",
    wordlist="/usr/share/wordlists/rockyou.txt",
    bssid="AA:BB:CC:DD:EE:FF"
)

if result.get("key_found"):
    print(f"Password found: {result['key']}")
```

## Hashcat Functions

### 1. Dictionary Attack

```python
from hashcat_tools import hashcat_dictionary_attack

# Crack MD5 hashes
result = hashcat_dictionary_attack(
    hash_file="hashes.txt",
    wordlist="/usr/share/wordlists/rockyou.txt",
    hash_type=0,  # MD5
    output_file="cracked.txt"
)

# Crack NTLM hashes with rules
result = hashcat_dictionary_attack(
    hash_file="ntlm_hashes.txt",
    wordlist="/usr/share/wordlists/rockyou.txt",
    hash_type=1000,  # NTLM
    rules_file="/usr/share/hashcat/rules/best64.rule",
    output_file="cracked_ntlm.txt"
)
```

### 2. Brute-Force Attack

```python
from hashcat_tools import hashcat_brute_force

# 6-character alphanumeric brute-force
result = hashcat_brute_force(
    hash_file="hashes.txt",
    mask="?a?a?a?a?a?a",  # ?a = all characters
    hash_type=1400,  # SHA256
    output_file="brute_cracked.txt"
)

# 8-digit PIN
result = hashcat_brute_force(
    hash_file="pins.txt",
    mask="?d?d?d?d?d?d?d?d",  # ?d = digits
    hash_type=0
)
```

### 3. Retrieve Cracked Passwords

```python
from hashcat_tools import hashcat_get_cracked

result = hashcat_get_cracked(
    hash_file="hashes.txt",
    hash_type=1000
)

for entry in result["cracked_passwords"]:
    print(f"{entry['hash']} : {entry['plaintext']}")
```

### 4. Hash Identification

```python
from hashcat_tools import hashcat_identify_hash

result = hashcat_identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")
print(result["possible_types"])  # ['MD5', 'NTLM']
```

### 5. Performance Benchmark

```python
from hashcat_tools import hashcat_performance_test

# Benchmark all hash types
result = hashcat_performance_test()

# Benchmark specific hash type
result = hashcat_performance_test(hash_type=1000)  # NTLM
```

## Common Hash Types Reference

| Hash Type | Code | Example Use Case |
|-----------|------|------------------|
| MD5 | 0 | Legacy web apps |
| SHA1 | 100 | Git commits, old systems |
| SHA256 | 1400 | Modern web apps |
| SHA512 | 1700 | Linux password hashes |
| NTLM | 1000 | Windows passwords |
| WPA/WPA2 | 2500 | WiFi passwords |
| WPA/WPA2 PMKID | 16800 | WiFi (newer) |
| NetNTLMv2 | 5600 | Windows network auth |
| bcrypt | 3200 | Modern web apps |

## Common Mask Patterns

| Mask | Description | Example |
|------|-------------|---------|
| ?l | Lowercase letters | abcdefghijklmnopqrstuvwxyz |
| ?u | Uppercase letters | ABCDEFGHIJKLMNOPQRSTUVWXYZ |
| ?d | Digits | 0123456789 |
| ?s | Special characters | !@#$%^&*()... |
| ?a | All characters | All of the above |
| ?b | All bytes | 0x00 - 0xff |

### Example Masks
- `?l?l?l?l?l?l` - 6 lowercase letters
- `?u?l?l?l?l?d?d` - Capital + 4 lower + 2 digits (e.g., "Hello99")
- `?d?d?d?d` - 4-digit PIN
- `?a?a?a?a?a?a?a?a` - 8 characters (any)

## Red Team Workflows

### Workflow 1: WPA2 Handshake Capture and Crack

```python
# Step 1: Start monitor mode
aircrack_start_monitor("wlan0")

# Step 2: Scan for networks
scan = aircrack_scan_networks(
    interface="wlan0mon",
    duration=30,
    output_file="network_scan"
)

# Step 3: Target specific network and capture handshake
capture = aircrack_scan_networks(
    interface="wlan0mon",
    channel=6,
    output_file="handshake_capture",
    duration=120
)

# Step 4: Send deauth to force handshake
deauth = aircrack_deauth_attack(
    interface="wlan0mon",
    bssid="TARGET_BSSID",
    count=10
)

# Step 5: Crack the password
crack = aircrack_crack_password(
    capture_file="handshake_capture-01.cap",
    wordlist="/usr/share/wordlists/rockyou.txt",
    bssid="TARGET_BSSID"
)

# Step 6: Stop monitor mode
aircrack_stop_monitor("wlan0mon")
```

### Workflow 2: Progressive Hash Cracking

```python
# Step 1: Identify hash type
identify = hashcat_identify_hash("5f4dcc3b5aa765d61d8327deb882cf99")

# Step 2: Try dictionary attack
dict_attack = hashcat_dictionary_attack(
    hash_file="hashes.txt",
    wordlist="/usr/share/wordlists/rockyou.txt",
    hash_type=0
)

# Step 3: Apply rules for variations
rules_attack = hashcat_dictionary_attack(
    hash_file="hashes.txt",
    wordlist="/usr/share/wordlists/rockyou.txt",
    hash_type=0,
    rules_file="/usr/share/hashcat/rules/best64.rule"
)

# Step 4: Brute-force remaining
brute = hashcat_brute_force(
    hash_file="hashes.txt",
    mask="?a?a?a?a?a?a",
    hash_type=0
)

# Step 5: Retrieve all cracked passwords
results = hashcat_get_cracked("hashes.txt", hash_type=0)
```

### Workflow 3: Active Directory Hash Extraction and Cracking

```python
# Assuming you've extracted NTLM hashes from AD

# Step 1: Save hashes to file
with open("ntlm_hashes.txt", "w") as f:
    f.write("Administrator:500:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\n")
    f.write("user1:1001:aad3b435b51404eeaad3b435b51404ee:2b576acbe6bcfda7294d6bd18041b8fe:::\n")

# Step 2: Extract just the NTLM hashes (4th field)
import subprocess
subprocess.run(["cut", "-d:", "-f4", "ntlm_hashes.txt"], 
               stdout=open("ntlm_only.txt", "w"))

# Step 3: Dictionary attack
crack = hashcat_dictionary_attack(
    hash_file="ntlm_only.txt",
    wordlist="/usr/share/wordlists/rockyou.txt",
    hash_type=1000,  # NTLM
    rules_file="/usr/share/hashcat/rules/best64.rule"
)

# Step 4: Get results
results = hashcat_get_cracked("ntlm_only.txt", hash_type=1000)
```

## API Endpoint Examples

If integrating with FastAPI:

```python
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from aircrack_tools import *
from hashcat_tools import *

app = FastAPI()

class ScanRequest(BaseModel):
    interface: str
    channel: int = None
    duration: int = 60

@app.post("/wireless/scan")
async def scan_networks(request: ScanRequest):
    try:
        result = aircrack_scan_networks(
            interface=request.interface,
            channel=request.channel,
            duration=request.duration,
            output_file=f"scan_{request.interface}"
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

class HashCrackRequest(BaseModel):
    hash_file: str
    wordlist: str
    hash_type: int = 0

@app.post("/hashcat/crack")
async def crack_hashes(request: HashCrackRequest):
    try:
        result = hashcat_dictionary_attack(
            hash_file=request.hash_file,
            wordlist=request.wordlist,
            hash_type=request.hash_type
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
```

## Security Considerations

### Legal Authorization
- **ALWAYS** obtain written authorization before testing
- Document scope of engagement
- Use only on networks/systems you own or have explicit permission to test

### Operational Security
- Use dedicated testing environments when possible
- Sanitize output files before sharing
- Secure storage of captured data
- Proper data destruction post-engagement

### Best Practices
- Start with passive reconnaissance
- Use targeted attacks over broad scanning
- Monitor for detection and adjust tactics
- Document all actions for reporting

## Troubleshooting

### Aircrack-ng Issues

**Monitor mode won't start:**
```bash
# Kill interfering processes
sudo airmon-ng check kill

# Restart NetworkManager if needed
sudo service NetworkManager restart
```

**No handshake captured:**
- Ensure clients are connected to target AP
- Increase deauth packet count
- Try capturing on correct channel
- Verify monitor mode is active

### Hashcat Issues

**GPU not detected:**
```bash
# Install OpenCL/CUDA drivers
sudo apt install ocl-icd-libopencl1 nvidia-driver

# Verify GPU detection
hashcat -I
```

**Out of memory:**
- Reduce workload with `-w` parameter
- Use smaller wordlists
- Enable incremental mode

## Performance Optimization

### Hashcat Performance Tips

1. **Use GPU acceleration:**
```python
result = hashcat_dictionary_attack(
    hash_file="hashes.txt",
    wordlist="wordlist.txt",
    additional_args="-O"  # Optimized kernel
)
```

2. **Adjust workload:**
```python
# Low: -w 1, Medium: -w 2, High: -w 3, Insane: -w 4
additional_args="-w 3"
```

3. **Session management for long runs:**
```python
result = hashcat_dictionary_attack(
    hash_file="huge_hashlist.txt",
    wordlist="rockyou.txt",
    session_name="long_crack_session"
)

# Resume later
result = hashcat_restore_session("long_crack_session")
```

## Output Files Reference

### Aircrack-ng Output Files

- `.cap` - Packet capture file
- `.csv` - Network scan results
- `.kismet.csv` - Kismet-format network data

### Hashcat Output Files

- `.potfile` - Successfully cracked hashes (default: ~/.hashcat/hashcat.potfile)
- Output file (if specified) - Cracked hash:plaintext pairs
- `.restore` - Session restore file
- `.log` - Session log file

## Support and Resources

- Aircrack-ng documentation: https://www.aircrack-ng.org/documentation.html
- Hashcat wiki: https://hashcat.net/wiki/
- Common wordlists: https://github.com/danielmiessler/SecLists

## License

These tools are provided for authorized security testing only. Use responsibly and ethically.
