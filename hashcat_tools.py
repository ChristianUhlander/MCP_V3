"""
Hashcat Integration for Kali MCP Server
Provides functions for password hash cracking and analysis
"""

import subprocess
import json
import os
from typing import Dict, List, Optional, Any
from enum import IntEnum


class HashMode(IntEnum):
    """Common hash modes for hashcat"""
    MD5 = 0
    SHA1 = 100
    SHA256 = 1400
    SHA512 = 1700
    NTLM = 1000
    WPA_WPA2 = 2500
    WPA_WPA2_PMKID = 16800
    NETNTLMV2 = 5600
    KERBEROS_TGS = 13100
    BCRYPT = 3200
    SCRYPT = 8900
    ARGON2 = 10900


class AttackMode(IntEnum):
    """Hashcat attack modes"""
    STRAIGHT = 0  # Dictionary attack
    COMBINATION = 1  # Combinator attack
    BRUTE_FORCE = 3  # Brute-force/mask attack
    HYBRID_WORDLIST_MASK = 6  # Hybrid Wordlist + Mask
    HYBRID_MASK_WORDLIST = 7  # Hybrid Mask + Wordlist


class HashcatError(Exception):
    """Custom exception for hashcat related errors"""
    pass


def execute_command(command: List[str], timeout: int = 3600) -> Dict[str, Any]:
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


def hashcat_crack(
    hash_file: str,
    attack_mode: int = AttackMode.STRAIGHT,
    hash_type: int = HashMode.MD5,
    wordlist: Optional[str] = None,
    mask: Optional[str] = None,
    rules_file: Optional[str] = None,
    output_file: Optional[str] = None,
    session_name: Optional[str] = None,
    additional_args: str = "",
    timeout: int = 3600
) -> Dict[str, Any]:
    """
    Crack password hashes using hashcat
    
    Args:
        hash_file: Path to file containing hashes
        attack_mode: Attack mode (0=straight, 3=brute-force, etc.)
        hash_type: Hash type code (0=MD5, 1000=NTLM, etc.)
        wordlist: Path to wordlist file (required for dictionary attacks)
        mask: Mask for brute-force attacks (e.g., '?a?a?a?a?a?a?a?a')
        rules_file: Path to rules file for mangling wordlist
        output_file: Output file for cracked hashes
        session_name: Session name for pause/resume
        additional_args: Additional hashcat arguments
        timeout: Command timeout in seconds
        
    Returns:
        Command execution results with cracked passwords
    """
    command = ["hashcat", "-m", str(hash_type), "-a", str(attack_mode)]
    
    if session_name:
        command.extend(["--session", session_name])
    
    if output_file:
        command.extend(["-o", output_file, "--outfile-format=2"])
    
    if rules_file:
        command.extend(["-r", rules_file])
    
    if additional_args:
        command.extend(additional_args.split())
    
    command.append(hash_file)
    
    if attack_mode in [AttackMode.STRAIGHT, AttackMode.COMBINATION]:
        if not wordlist:
            raise HashcatError("Wordlist required for dictionary-based attacks")
        command.append(wordlist)
    elif attack_mode == AttackMode.BRUTE_FORCE:
        if mask:
            command.append(mask)
    
    result = execute_command(command, timeout=timeout)
    result["command"] = " ".join(command)
    
    # Parse output for statistics
    result["statistics"] = parse_hashcat_output(result["stdout"])
    
    return result


def hashcat_benchmark(
    hash_type: Optional[int] = None,
    additional_args: str = ""
) -> Dict[str, Any]:
    """
    Run hashcat benchmark to test performance
    
    Args:
        hash_type: Specific hash type to benchmark (None = all)
        additional_args: Additional hashcat arguments
        
    Returns:
        Benchmark results
    """
    command = ["hashcat", "-b"]
    
    if hash_type is not None:
        command.extend(["-m", str(hash_type)])
    
    if additional_args:
        command.extend(additional_args.split())
    
    result = execute_command(command, timeout=600)
    result["command"] = " ".join(command)
    return result


def hashcat_show_cracked(
    hash_file: str,
    hash_type: int = HashMode.MD5,
    output_format: int = 2
) -> Dict[str, Any]:
    """
    Show previously cracked hashes from potfile
    
    Args:
        hash_file: Path to hash file
        hash_type: Hash type code
        output_format: Output format (2 = hash:plain)
        
    Returns:
        Previously cracked passwords
    """
    command = [
        "hashcat",
        "-m", str(hash_type),
        "--show",
        "--outfile-format", str(output_format),
        hash_file
    ]
    
    result = execute_command(command)
    result["command"] = " ".join(command)
    
    # Parse cracked hashes
    cracked = []
    for line in result["stdout"].split("\n"):
        if ":" in line and line.strip():
            parts = line.split(":", 1)
            if len(parts) == 2:
                cracked.append({
                    "hash": parts[0].strip(),
                    "plaintext": parts[1].strip()
                })
    
    result["cracked_passwords"] = cracked
    result["total_cracked"] = len(cracked)
    
    return result


def hashcat_restore_session(session_name: str) -> Dict[str, Any]:
    """
    Restore a previously saved hashcat session
    
    Args:
        session_name: Name of the session to restore
        
    Returns:
        Command execution results
    """
    command = ["hashcat", "--session", session_name, "--restore"]
    
    result = execute_command(command, timeout=3600)
    result["command"] = " ".join(command)
    return result


def hashcat_left_hashes(
    hash_file: str,
    hash_type: int = HashMode.MD5,
    output_file: Optional[str] = None
) -> Dict[str, Any]:
    """
    Show hashes that have not been cracked yet
    
    Args:
        hash_file: Path to hash file
        hash_type: Hash type code
        output_file: Optional output file for uncracked hashes
        
    Returns:
        List of uncracked hashes
    """
    command = ["hashcat", "-m", str(hash_type), "--left", hash_file]
    
    if output_file:
        command.extend(["-o", output_file])
    
    result = execute_command(command)
    result["command"] = " ".join(command)
    
    # Parse uncracked hashes
    uncracked = [line.strip() for line in result["stdout"].split("\n") if line.strip()]
    result["uncracked_hashes"] = uncracked
    result["total_uncracked"] = len(uncracked)
    
    return result


def hashcat_identify_hash(hash_value: str) -> Dict[str, Any]:
    """
    Attempt to identify hash type (uses hashid tool if available)
    
    Args:
        hash_value: The hash to identify
        
    Returns:
        Possible hash types
    """
    # Try using hashid if available
    result = execute_command(["which", "hashid"])
    
    if result["returncode"] == 0:
        # hashid is available
        cmd_result = execute_command(["hashid", hash_value])
        return {
            "hash": hash_value,
            "identification": cmd_result["stdout"],
            "tool": "hashid"
        }
    else:
        # Fallback to basic identification based on length
        hash_len = len(hash_value)
        possible_types = []
        
        if hash_len == 32:
            possible_types.extend(["MD5", "NTLM"])
        elif hash_len == 40:
            possible_types.append("SHA1")
        elif hash_len == 64:
            possible_types.append("SHA256")
        elif hash_len == 128:
            possible_types.append("SHA512")
        
        return {
            "hash": hash_value,
            "length": hash_len,
            "possible_types": possible_types,
            "tool": "basic_length_check",
            "note": "Install hashid for more accurate identification"
        }


def hashcat_generate_maskfile(
    output_file: str,
    masks: List[str]
) -> Dict[str, Any]:
    """
    Generate a mask file for hashcat
    
    Args:
        output_file: Path to output mask file
        masks: List of masks to include
        
    Returns:
        File creation status
    """
    try:
        with open(output_file, 'w') as f:
            for mask in masks:
                f.write(f"{mask}\n")
        
        return {
            "success": True,
            "output_file": output_file,
            "masks_count": len(masks)
        }
    except Exception as e:
        return {
            "success": False,
            "error": str(e)
        }


def parse_hashcat_output(output: str) -> Dict[str, Any]:
    """
    Parse hashcat output for statistics and results
    
    Args:
        output: Raw hashcat stdout
        
    Returns:
        Parsed statistics
    """
    stats = {
        "status": None,
        "progress": None,
        "recovered": None,
        "speed": None,
        "time_started": None,
        "time_estimated": None
    }
    
    for line in output.split("\n"):
        line = line.strip()
        
        if "Status" in line and ":" in line:
            stats["status"] = line.split(":", 1)[1].strip()
        elif "Progress" in line and ":" in line:
            stats["progress"] = line.split(":", 1)[1].strip()
        elif "Recovered" in line and ":" in line:
            stats["recovered"] = line.split(":", 1)[1].strip()
        elif "Speed" in line and ":" in line:
            stats["speed"] = line.split(":", 1)[1].strip()
        elif "Time.Started" in line and ":" in line:
            stats["time_started"] = line.split(":", 1)[1].strip()
        elif "Time.Estimated" in line and ":" in line:
            stats["time_estimated"] = line.split(":", 1)[1].strip()
    
    return stats


def check_hashcat_installation() -> Dict[str, Any]:
    """
    Check if hashcat is properly installed
    
    Returns:
        Installation status and version info
    """
    result = execute_command(["which", "hashcat"])
    
    if result["returncode"] != 0:
        return {
            "installed": False,
            "message": "hashcat not found in PATH"
        }
    
    # Get version
    version_result = execute_command(["hashcat", "--version"])
    
    return {
        "installed": True,
        "path": result["stdout"].strip(),
        "version": version_result["stdout"].strip()
    }


# MCP Server Function Definitions
def hashcat_dictionary_attack(
    hash_file: str,
    wordlist: str,
    hash_type: int = HashMode.MD5,
    rules_file: Optional[str] = None,
    output_file: Optional[str] = None,
    session_name: Optional[str] = None
) -> Dict[str, Any]:
    """
    MCP function: Perform dictionary attack on hashes
    
    Args:
        hash_file: Path to file containing hashes
        wordlist: Path to wordlist file
        hash_type: Hash type code
        rules_file: Optional rules file for mangling
        output_file: Optional output file for cracked hashes
        session_name: Optional session name for pause/resume
        
    Returns:
        Cracking results
    """
    return hashcat_crack(
        hash_file=hash_file,
        attack_mode=AttackMode.STRAIGHT,
        hash_type=hash_type,
        wordlist=wordlist,
        rules_file=rules_file,
        output_file=output_file,
        session_name=session_name
    )


def hashcat_brute_force(
    hash_file: str,
    mask: str,
    hash_type: int = HashMode.MD5,
    output_file: Optional[str] = None,
    session_name: Optional[str] = None
) -> Dict[str, Any]:
    """
    MCP function: Perform brute-force attack on hashes
    
    Args:
        hash_file: Path to file containing hashes
        mask: Brute-force mask (e.g., '?a?a?a?a?a?a')
        hash_type: Hash type code
        output_file: Optional output file for cracked hashes
        session_name: Optional session name for pause/resume
        
    Returns:
        Cracking results
    """
    return hashcat_crack(
        hash_file=hash_file,
        attack_mode=AttackMode.BRUTE_FORCE,
        hash_type=hash_type,
        mask=mask,
        output_file=output_file,
        session_name=session_name
    )


def hashcat_get_cracked(
    hash_file: str,
    hash_type: int = HashMode.MD5
) -> Dict[str, Any]:
    """
    MCP function: Retrieve previously cracked passwords
    
    Args:
        hash_file: Path to hash file
        hash_type: Hash type code
        
    Returns:
        List of cracked passwords
    """
    return hashcat_show_cracked(hash_file, hash_type)


def hashcat_performance_test(
    hash_type: Optional[int] = None
) -> Dict[str, Any]:
    """
    MCP function: Run performance benchmark
    
    Args:
        hash_type: Specific hash type to test (None = all)
        
    Returns:
        Benchmark results
    """
    return hashcat_benchmark(hash_type)


def hashcat_health_check() -> Dict[str, Any]:
    """
    MCP function: Check hashcat installation status
    
    Returns:
        Installation status and version
    """
    return check_hashcat_installation()


# Common masks for brute-force attacks
COMMON_MASKS = {
    "numeric_4": "?d?d?d?d",
    "numeric_6": "?d?d?d?d?d?d",
    "numeric_8": "?d?d?d?d?d?d?d?d",
    "lower_alpha_6": "?l?l?l?l?l?l",
    "lower_alpha_8": "?l?l?l?l?l?l?l?l",
    "upper_alpha_6": "?u?u?u?u?u?u",
    "mixed_alpha_6": "?l?l?l?l?l?l",
    "alphanumeric_6": "?a?a?a?a?a?a",
    "alphanumeric_8": "?a?a?a?a?a?a?a?a",
}


# Common wordlists paths (may vary by system)
COMMON_WORDLISTS = {
    "rockyou": "/usr/share/wordlists/rockyou.txt",
    "rockyou_gz": "/usr/share/wordlists/rockyou.txt.gz",
    "common_passwords": "/usr/share/wordlists/common-passwords.txt",
    "dirb_common": "/usr/share/wordlists/dirb/common.txt",
}


# Common rules files
COMMON_RULES = {
    "best64": "/usr/share/hashcat/rules/best64.rule",
    "d3ad0ne": "/usr/share/hashcat/rules/d3ad0ne.rule",
    "dive": "/usr/share/hashcat/rules/dive.rule",
}
