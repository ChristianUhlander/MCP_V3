#!/usr/bin/env python3
"""
MCP-Kali Bridge Diagnostic Tool
Run this on the Kali machine to diagnose hanging issues

Usage: python3 diagnose_mcp.py
"""

import os
import sys
import socket
import subprocess
import time
import json

def banner():
    print("""
╔══════════════════════════════════════════════════════════════════╗
║           MCP-KALI DIAGNOSTIC TOOL                               ║
╚══════════════════════════════════════════════════════════════════╝
""")

def check_port(host, port, timeout=2):
    """Check if a port is open"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except Exception as e:
        return False

def check_http(url, timeout=5):
    """Check HTTP endpoint"""
    try:
        import requests
        resp = requests.get(url, timeout=timeout)
        return resp.status_code, resp.elapsed.total_seconds()
    except Exception as e:
        return None, str(e)

def find_processes(name):
    """Find running processes by name"""
    try:
        result = subprocess.run(
            ['pgrep', '-a', '-f', name],
            capture_output=True, text=True, timeout=5
        )
        return result.stdout.strip().split('\n') if result.stdout.strip() else []
    except:
        return []

def check_config():
    """Check config.py for timeout values"""
    config_paths = [
        './config.py',
        '/home/kali/Documents/MCP-Kali-Server/v4/config.py',
        '../config.py'
    ]
    
    for path in config_paths:
        if os.path.exists(path):
            print(f"\n📄 Found config at: {path}")
            try:
                with open(path) as f:
                    content = f.read()
                    
                # Look for timeout values
                import re
                timeouts = re.findall(r'(\w*TIMEOUT\w*)\s*[=:]\s*(\d+)', content, re.IGNORECASE)
                if timeouts:
                    print("   Timeout settings found:")
                    for name, value in timeouts:
                        print(f"     {name} = {value}s")
                return True
            except Exception as e:
                print(f"   Error reading: {e}")
    
    print("\n⚠ config.py not found in common locations")
    return False

def main():
    banner()
    
    print("1️⃣  CHECKING NETWORK PORTS")
    print("-" * 50)
    
    ports_to_check = [
        (5000, "Kali API Server (Flask)"),
        (3000, "OWASP Juice Shop"),
        (8080, "Alternative web server"),
    ]
    
    for port, desc in ports_to_check:
        status = "✅ OPEN" if check_port('localhost', port) else "❌ CLOSED"
        print(f"   Port {port}: {status} ({desc})")
    
    print("\n2️⃣  CHECKING KALI API SERVER")
    print("-" * 50)
    
    # Check if Flask server is running
    flask_procs = find_processes('kali_server')
    if flask_procs:
        print("   ✅ Kali server process found:")
        for proc in flask_procs[:3]:
            print(f"      {proc[:80]}")
    else:
        print("   ❌ No kali_server process found")
    
    # Check health endpoint
    if check_port('localhost', 5000):
        print("\n   Testing /health endpoint...")
        status, elapsed = check_http('http://localhost:5000/health')
        if status:
            print(f"   ✅ Health check: HTTP {status} in {elapsed:.3f}s")
        else:
            print(f"   ❌ Health check failed: {elapsed}")
    
    print("\n3️⃣  CHECKING MCP BRIDGE")
    print("-" * 50)
    
    mcp_procs = find_processes('mcp_server')
    if mcp_procs:
        print("   ✅ MCP bridge process found:")
        for proc in mcp_procs[:3]:
            print(f"      {proc[:80]}")
    else:
        print("   ⚠ No mcp_server process found (may be managed by Claude Desktop)")
    
    print("\n4️⃣  CHECKING CONFIG TIMEOUTS")
    print("-" * 50)
    check_config()
    
    print("\n5️⃣  QUICK COMMAND TEST")
    print("-" * 50)
    
    if check_port('localhost', 5000):
        try:
            import requests
            print("   Testing command execution via API...")
            start = time.time()
            resp = requests.post(
                'http://localhost:5000/api/command',
                json={'command': 'echo "test"', 'timeout': 5},
                timeout=10
            )
            elapsed = time.time() - start
            
            if resp.status_code == 200:
                print(f"   ✅ Command test passed in {elapsed:.3f}s")
            else:
                print(f"   ❌ Command test failed: HTTP {resp.status_code}")
                print(f"      Response: {resp.text[:200]}")
        except requests.exceptions.Timeout:
            print("   ❌ TIMEOUT - API not responding within 10s")
            print("      This is likely the cause of the hanging!")
        except Exception as e:
            print(f"   ❌ Error: {e}")
    else:
        print("   ⚠ Skipped - port 5000 not open")
    
    print("\n6️⃣  CHECKING LOG FILES")
    print("-" * 50)
    
    log_files = [
        '/tmp/mcp_bridge_verbose.log',
        '/tmp/kali_server.log',
        '/var/log/kali-mcp.log'
    ]
    
    for log_path in log_files:
        if os.path.exists(log_path):
            size = os.path.getsize(log_path)
            print(f"   📄 {log_path} ({size} bytes)")
            # Show last few lines
            try:
                result = subprocess.run(
                    ['tail', '-3', log_path],
                    capture_output=True, text=True, timeout=5
                )
                if result.stdout:
                    for line in result.stdout.strip().split('\n'):
                        print(f"      {line[:70]}")
            except:
                pass
        else:
            print(f"   ❌ {log_path} not found")
    
    print("\n" + "=" * 50)
    print("RECOMMENDATIONS:")
    print("=" * 50)
    
    if not check_port('localhost', 5000):
        print("🔴 START THE KALI API SERVER:")
        print("   cd /home/kali/Documents/MCP-Kali-Server/v4/")
        print("   python3 kali_server_v4.py")
    
    print("""
📝 COMMON FIXES FOR HANGING:

1. Reduce REQUEST_TIMEOUT in MCP bridge config:
   - Edit config.py, set REQUEST_TIMEOUT = 60 (not 300+)

2. Check if Flask server is blocked:
   - Look for long-running commands that never complete
   - Check: ps aux | grep python

3. Enable verbose logging:
   - Replace mcp_server_v4.py with mcp_server_v4_verbose.py
   - Check /tmp/mcp_bridge_verbose.log for details

4. Restart both services:
   - Kill existing: pkill -f kali_server; pkill -f mcp_server
   - Restart Claude Desktop to reload MCP
""")

if __name__ == "__main__":
    main()
