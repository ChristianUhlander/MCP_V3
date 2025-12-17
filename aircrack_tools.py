"""
Aircrack-ng Suite Integration for Kali MCP Server
Provides functions for wireless security testing and packet analysis
"""

import subprocess
import json
from typing import Dict, List, Optional, Any


class AircrackError(Exception):
    """Custom exception for aircrack-ng related errors"""
    pass


def execute_command(command: List[str], timeout: int = 300) -> Dict[str, Any]:
    """
    Execute a command and return structured output
    
    Args:
        command: Command as list of strings
        timeout: Command timeout in seconds
        
    Returns:
        Dictionary with stdout, stderr, and returncode
    """
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return {
            "stdout": result.stdout,
            "stderr": result.stderr,
            "returncode": result.returncode,
            "success": result.returncode == 0
        }
    except subprocess.TimeoutExpired:
        return {
            "stdout": "",
            "stderr": f"Command timed out after {timeout} seconds",
            "returncode": -1,
            "success": False
        }
    except Exception as e:
        return {
            "stdout": "",
            "stderr": str(e),
            "returncode": -1,
            "success": False
        }


def airmon_ng_start(interface: str) -> Dict[str, Any]:
    """
    Start monitor mode on a wireless interface
    
    Args:
        interface: Wireless interface name (e.g., 'wlan0')
        
    Returns:
        Command execution results
    """
    command = ["airmon-ng", "start", interface]
    result = execute_command(command)
    result["command"] = " ".join(command)
    return result


def airmon_ng_stop(interface: str) -> Dict[str, Any]:
    """
    Stop monitor mode on a wireless interface
    
    Args:
        interface: Monitor interface name (e.g., 'wlan0mon')
        
    Returns:
        Command execution results
    """
    command = ["airmon-ng", "stop", interface]
    result = execute_command(command)
    result["command"] = " ".join(command)
    return result


def airmon_ng_check() -> Dict[str, Any]:
    """
    Check for processes that might interfere with monitor mode
    
    Returns:
        List of interfering processes
    """
    command = ["airmon-ng", "check"]
    result = execute_command(command)
    result["command"] = " ".join(command)
    return result


def airmon_ng_check_kill() -> Dict[str, Any]:
    """
    Kill processes that might interfere with monitor mode
    
    Returns:
        Command execution results
    """
    command = ["airmon-ng", "check", "kill"]
    result = execute_command(command)
    result["command"] = " ".join(command)
    return result


def airodump_ng_scan(
    interface: str,
    channel: Optional[int] = None,
    output_file: Optional[str] = None,
    bssid: Optional[str] = None,
    duration: int = 60,
    additional_args: str = ""
) -> Dict[str, Any]:
    """
    Capture wireless packets and discover networks
    
    Args:
        interface: Monitor mode interface (e.g., 'wlan0mon')
        channel: Specific channel to monitor (optional)
        output_file: Output file prefix for capture files
        bssid: Target specific BSSID (optional)
        duration: Scan duration in seconds
        additional_args: Additional airodump-ng arguments
        
    Returns:
        Command execution results and capture file paths
    """
    command = ["timeout", str(duration), "airodump-ng"]
    
    if channel:
        command.extend(["-c", str(channel)])
    
    if bssid:
        command.extend(["--bssid", bssid])
    
    if output_file:
        command.extend(["-w", output_file, "--output-format", "csv,cap,kismet"])
    
    if additional_args:
        command.extend(additional_args.split())
    
    command.append(interface)
    
    result = execute_command(command, timeout=duration + 10)
    result["command"] = " ".join(command)
    
    if output_file:
        result["output_files"] = {
            "cap": f"{output_file}-01.cap",
            "csv": f"{output_file}-01.csv",
            "kismet": f"{output_file}-01.kismet.csv"
        }
    
    return result


def aireplay_ng_deauth(
    interface: str,
    bssid: str,
    client: Optional[str] = None,
    count: int = 0,
    additional_args: str = ""
) -> Dict[str, Any]:
    """
    Send deauthentication packets
    
    Args:
        interface: Monitor mode interface
        bssid: Target AP BSSID
        client: Target client MAC (optional, broadcasts to all if not specified)
        count: Number of deauth packets (0 = continuous)
        additional_args: Additional aireplay-ng arguments
        
    Returns:
        Command execution results
    """
    command = ["aireplay-ng", "--deauth", str(count), "-a", bssid]
    
    if client:
        command.extend(["-c", client])
    
    if additional_args:
        command.extend(additional_args.split())
    
    command.append(interface)
    
    result = execute_command(command)
    result["command"] = " ".join(command)
    return result


def aireplay_ng_fake_auth(
    interface: str,
    bssid: str,
    reassociation_timing: int = 0,
    additional_args: str = ""
) -> Dict[str, Any]:
    """
    Perform fake authentication with an AP
    
    Args:
        interface: Monitor mode interface
        bssid: Target AP BSSID
        reassociation_timing: Reassociation timing in seconds
        additional_args: Additional aireplay-ng arguments
        
    Returns:
        Command execution results
    """
    command = ["aireplay-ng", "--fakeauth", str(reassociation_timing), "-a", bssid]
    
    if additional_args:
        command.extend(additional_args.split())
    
    command.append(interface)
    
    result = execute_command(command)
    result["command"] = " ".join(command)
    return result


def aircrack_ng_crack(
    capture_file: str,
    wordlist: Optional[str] = None,
    bssid: Optional[str] = None,
    essid: Optional[str] = None,
    additional_args: str = ""
) -> Dict[str, Any]:
    """
    Crack WEP/WPA/WPA2 keys from capture files
    
    Args:
        capture_file: Path to capture file (.cap, .pcap, .ivs)
        wordlist: Path to wordlist file for WPA/WPA2 cracking
        bssid: Target specific BSSID
        essid: Target specific ESSID
        additional_args: Additional aircrack-ng arguments
        
    Returns:
        Command execution results including found key if successful
    """
    command = ["aircrack-ng"]
    
    if wordlist:
        command.extend(["-w", wordlist])
    
    if bssid:
        command.extend(["-b", bssid])
    
    if essid:
        command.extend(["-e", essid])
    
    if additional_args:
        command.extend(additional_args.split())
    
    command.append(capture_file)
    
    result = execute_command(command, timeout=3600)  # 1 hour timeout for cracking
    result["command"] = " ".join(command)
    
    # Parse output for key if found
    if "KEY FOUND" in result["stdout"]:
        result["key_found"] = True
        # Extract the key from output
        for line in result["stdout"].split("\n"):
            if "KEY FOUND" in line:
                result["key"] = line.split("[")[-1].split("]")[0].strip()
    else:
        result["key_found"] = False
    
    return result


def airbase_ng_create_ap(
    interface: str,
    essid: str,
    channel: int = 6,
    bssid: Optional[str] = None,
    additional_args: str = ""
) -> Dict[str, Any]:
    """
    Create a fake access point
    
    Args:
        interface: Monitor mode interface
        essid: ESSID for the fake AP
        channel: Channel to broadcast on
        bssid: Custom BSSID (optional)
        additional_args: Additional airbase-ng arguments
        
    Returns:
        Command execution results
    """
    command = ["airbase-ng", "-e", essid, "-c", str(channel)]
    
    if bssid:
        command.extend(["-a", bssid])
    
    if additional_args:
        command.extend(additional_args.split())
    
    command.append(interface)
    
    result = execute_command(command)
    result["command"] = " ".join(command)
    return result


def packetforge_ng_create(
    output_file: str,
    packet_type: str = "arp",
    source_mac: Optional[str] = None,
    dest_mac: Optional[str] = None,
    bssid: Optional[str] = None,
    additional_args: str = ""
) -> Dict[str, Any]:
    """
    Create custom packets for injection
    
    Args:
        output_file: Output file path for the packet
        packet_type: Type of packet to create (arp, udp, etc.)
        source_mac: Source MAC address
        dest_mac: Destination MAC address
        bssid: BSSID
        additional_args: Additional packetforge-ng arguments
        
    Returns:
        Command execution results
    """
    command = ["packetforge-ng", "-0", "-w", output_file]
    
    if source_mac:
        command.extend(["-s", source_mac])
    
    if dest_mac:
        command.extend(["-d", dest_mac])
    
    if bssid:
        command.extend(["-b", bssid])
    
    if additional_args:
        command.extend(additional_args.split())
    
    result = execute_command(command)
    result["command"] = " ".join(command)
    result["output_file"] = output_file
    return result


def check_aircrack_installation() -> Dict[str, Any]:
    """
    Check if aircrack-ng suite is properly installed
    
    Returns:
        Installation status and available tools
    """
    tools = [
        "airmon-ng",
        "airodump-ng",
        "aireplay-ng",
        "aircrack-ng",
        "airbase-ng",
        "packetforge-ng"
    ]
    
    status = {}
    all_installed = True
    
    for tool in tools:
        result = execute_command(["which", tool])
        installed = result["returncode"] == 0
        status[tool] = {
            "installed": installed,
            "path": result["stdout"].strip() if installed else None
        }
        if not installed:
            all_installed = False
    
    return {
        "all_installed": all_installed,
        "tools": status
    }


# MCP Server Function Definitions
def aircrack_start_monitor(interface: str) -> Dict[str, Any]:
    """
    MCP function: Start monitor mode on wireless interface
    
    Args:
        interface: Wireless interface name
        
    Returns:
        Execution results
    """
    return airmon_ng_start(interface)


def aircrack_stop_monitor(interface: str) -> Dict[str, Any]:
    """
    MCP function: Stop monitor mode on wireless interface
    
    Args:
        interface: Monitor interface name
        
    Returns:
        Execution results
    """
    return airmon_ng_stop(interface)


def aircrack_scan_networks(
    interface: str,
    channel: Optional[int] = None,
    output_file: Optional[str] = None,
    duration: int = 60
) -> Dict[str, Any]:
    """
    MCP function: Scan for wireless networks
    
    Args:
        interface: Monitor mode interface
        channel: Specific channel to monitor
        output_file: Output file prefix
        duration: Scan duration in seconds
        
    Returns:
        Scan results and capture files
    """
    return airodump_ng_scan(interface, channel, output_file, duration=duration)


def aircrack_deauth_attack(
    interface: str,
    bssid: str,
    client: Optional[str] = None,
    count: int = 10
) -> Dict[str, Any]:
    """
    MCP function: Perform deauthentication attack
    
    Args:
        interface: Monitor mode interface
        bssid: Target AP BSSID
        client: Target client MAC
        count: Number of deauth packets
        
    Returns:
        Attack results
    """
    return aireplay_ng_deauth(interface, bssid, client, count)


def aircrack_crack_password(
    capture_file: str,
    wordlist: str,
    bssid: Optional[str] = None,
    essid: Optional[str] = None
) -> Dict[str, Any]:
    """
    MCP function: Crack WPA/WPA2 password from capture file
    
    Args:
        capture_file: Path to .cap file
        wordlist: Path to wordlist
        bssid: Target BSSID
        essid: Target ESSID
        
    Returns:
        Cracking results with key if found
    """
    return aircrack_ng_crack(capture_file, wordlist, bssid, essid)


def aircrack_health_check() -> Dict[str, Any]:
    """
    MCP function: Check aircrack-ng installation status
    
    Returns:
        Installation status of all tools
    """
    return check_aircrack_installation()
