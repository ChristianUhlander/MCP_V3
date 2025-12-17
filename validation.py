#!/usr/bin/env python3

"""
Input Validation Module for Kali MCP Server
Prevents injection attacks and validates user inputs
"""

import re
import ipaddress
from typing import Union, List
from urllib.parse import urlparse


class ValidationError(Exception):
    """Custom exception for validation failures"""
    pass


def validate_domain(domain: str) -> bool:
    """
    Validate domain format.
    
    Args:
        domain: Domain name to validate
        
    Returns:
        True if valid, False otherwise
        
    Examples:
        >>> validate_domain("example.com")
        True
        >>> validate_domain("sub.example.com")
        True
        >>> validate_domain("invalid domain")
        False
    """
    if not domain or len(domain) > 253:
        return False
    
    # Pattern for valid domain names
    pattern = r'^(?=.{1,253}$)(?:(?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)*(?!-)[A-Za-z0-9-]{1,63}(?<!-)$'
    return bool(re.match(pattern, domain))


def validate_ip(ip: str) -> bool:
    """
    Validate IP address (IPv4 or IPv6).
    
    Args:
        ip: IP address to validate
        
    Returns:
        True if valid, False otherwise
        
    Examples:
        >>> validate_ip("192.168.1.1")
        True
        >>> validate_ip("2001:0db8:85a3::8a2e:0370:7334")
        True
        >>> validate_ip("999.999.999.999")
        False
    """
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def validate_url(url: str) -> bool:
    """
    Validate URL format.
    
    Args:
        url: URL to validate
        
    Returns:
        True if valid, False otherwise
    """
    try:
        result = urlparse(url)
        return all([result.scheme in ['http', 'https'], result.netloc])
    except:
        return False


def validate_port(port: Union[str, int]) -> bool:
    """
    Validate port number.
    
    Args:
        port: Port number to validate
        
    Returns:
        True if valid, False otherwise
    """
    try:
        port_int = int(port)
        return 1 <= port_int <= 65535
    except (ValueError, TypeError):
        return False


def validate_port_range(port_range: str) -> bool:
    """
    Validate port range format (e.g., "80,443" or "1-1000").
    
    Args:
        port_range: Port range string to validate
        
    Returns:
        True if valid, False otherwise
        
    Examples:
        >>> validate_port_range("80,443,8080")
        True
        >>> validate_port_range("1-1000")
        True
        >>> validate_port_range("80-100,443")
        True
    """
    if not port_range:
        return True  # Empty is valid (means all ports)
    
    # Split by comma for multiple ports/ranges
    parts = port_range.split(',')
    
    for part in parts:
        part = part.strip()
        
        # Check if it's a range (e.g., "80-443")
        if '-' in part:
            try:
                start, end = part.split('-')
                if not (validate_port(start) and validate_port(end)):
                    return False
                if int(start) > int(end):
                    return False
            except:
                return False
        else:
            # Single port
            if not validate_port(part):
                return False
    
    return True


def validate_target(target: str) -> bool:
    """
    Validate target (can be domain, IP, or URL).
    
    Args:
        target: Target to validate
        
    Returns:
        True if valid, False otherwise
    """
    return validate_domain(target) or validate_ip(target) or validate_url(target)


def validate_filepath(filepath: str, allowed_dirs: List[str] = None) -> bool:
    """
    Validate file path and ensure it's within allowed directories.
    
    Args:
        filepath: File path to validate
        allowed_dirs: List of allowed directory paths
        
    Returns:
        True if valid, False otherwise
    """
    if not filepath:
        return False
    
    # Check for path traversal attempts
    if '..' in filepath or filepath.startswith('/'):
        if allowed_dirs:
            # If allowed_dirs specified, check if path is within them
            import os
            abs_path = os.path.abspath(filepath)
            return any(abs_path.startswith(os.path.abspath(d)) for d in allowed_dirs)
        return False
    
    # Check for null bytes
    if '\x00' in filepath:
        return False
    
    return True


def validate_wordlist_path(wordlist: str) -> bool:
    """
    Validate wordlist path (common wordlist locations).
    
    Args:
        wordlist: Wordlist path to validate
        
    Returns:
        True if valid, False otherwise
    """
    allowed_wordlist_dirs = [
        '/usr/share/wordlists/',
        '/usr/share/seclists/',
        '/opt/wordlists/',
        '/tmp/'
    ]
    
    return validate_filepath(wordlist, allowed_wordlist_dirs)


def validate_workspace_name(workspace: str) -> bool:
    """
    Validate workspace name (alphanumeric, dash, underscore only).
    
    Args:
        workspace: Workspace name to validate
        
    Returns:
        True if valid, False otherwise
    """
    if not workspace or len(workspace) > 64:
        return False
    
    pattern = r'^[a-zA-Z0-9_-]+$'
    return bool(re.match(pattern, workspace))


def validate_module_name(module: str) -> bool:
    """
    Validate module name format (e.g., "recon/domains-hosts/google_site_web").
    
    Args:
        module: Module name to validate
        
    Returns:
        True if valid, False otherwise
    """
    if not module:
        return False
    
    # Allow alphanumeric, slash, dash, underscore
    pattern = r'^[a-zA-Z0-9/_-]+$'
    return bool(re.match(pattern, module))


def sanitize_command_arg(arg: str) -> str:
    """
    Sanitize command argument by removing dangerous characters.
    
    Args:
        arg: Argument to sanitize
        
    Returns:
        Sanitized argument
    """
    # Remove dangerous shell characters
    dangerous_chars = [';', '&', '|', '`', '$', '(', ')', '<', '>', '\n', '\r']
    
    for char in dangerous_chars:
        arg = arg.replace(char, '')
    
    return arg


def validate_and_sanitize_target(target: str) -> str:
    """
    Validate and sanitize a target parameter.
    
    Args:
        target: Target to validate and sanitize
        
    Returns:
        Sanitized target
        
    Raises:
        ValidationError: If target is invalid
    """
    if not target:
        raise ValidationError("Target parameter is required")
    
    # Sanitize first
    target = sanitize_command_arg(target)
    
    # Then validate
    if not validate_target(target):
        raise ValidationError(f"Invalid target format: {target}")
    
    return target


def validate_scan_type(scan_type: str) -> bool:
    """
    Validate nmap scan type.
    
    Args:
        scan_type: Scan type to validate
        
    Returns:
        True if valid, False otherwise
    """
    # Allowed nmap scan types
    valid_scan_types = [
        '-sT', '-sS', '-sU', '-sV', '-sC', '-sA', '-sW', '-sM', '-sN', '-sF', '-sX',
        '-sCV', '-sV -sC', '-A', '-O', '-Pn', '-p-'
    ]
    
    # Check if it's a known safe scan type or combination
    scan_type = scan_type.strip()
    
    # Allow combinations of valid types
    parts = scan_type.split()
    return all(part in [item for sublist in [st.split() for st in valid_scan_types] for item in sublist] 
               for part in parts if part.startswith('-'))


if __name__ == "__main__":
    # Test validation functions
    print("Testing validation functions:")
    print(f"validate_domain('example.com'): {validate_domain('example.com')}")
    print(f"validate_ip('192.168.1.1'): {validate_ip('192.168.1.1')}")
    print(f"validate_url('http://example.com'): {validate_url('http://example.com')}")
    print(f"validate_port(80): {validate_port(80)}")
    print(f"validate_port_range('80,443'): {validate_port_range('80,443')}")
    print(f"validate_workspace_name('default'): {validate_workspace_name('default')}")
