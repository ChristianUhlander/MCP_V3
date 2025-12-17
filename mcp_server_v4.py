#!/usr/bin/env python3

"""
Enhanced MCP Server v4 with VERBOSE LOGGING
Client for communicating with the Enhanced Kali Linux Tools API Server

VERBOSE MODE: All requests/responses logged in detail for debugging
"""

import sys
import os
import argparse
import logging
import time
import json
from typing import Dict, Any, Optional, List
from datetime import datetime
import requests

from mcp.server.fastmcp import FastMCP

# Import our modules
from config import config
from validation import validate_target, ValidationError

# =============================================================================
# VERBOSE LOGGING CONFIGURATION
# =============================================================================

# Force DEBUG level for maximum verbosity
VERBOSE = True  # Set to False to reduce logging

# Custom formatter with colors for terminal
class ColorFormatter(logging.Formatter):
    """Custom formatter with colors for different log levels"""
    
    COLORS = {
        'DEBUG': '\033[36m',     # Cyan
        'INFO': '\033[32m',      # Green
        'WARNING': '\033[33m',   # Yellow
        'ERROR': '\033[31m',     # Red
        'CRITICAL': '\033[35m',  # Magenta
        'RESET': '\033[0m'
    }
    
    def format(self, record):
        color = self.COLORS.get(record.levelname, self.COLORS['RESET'])
        reset = self.COLORS['RESET']
        record.levelname = f"{color}{record.levelname}{reset}"
        return super().format(record)

# Configure logging with verbose output
log_handlers = []

# Console handler with colors
console_handler = logging.StreamHandler(sys.stderr)  # Use stderr for visibility
console_handler.setFormatter(ColorFormatter(
    "%(asctime)s [%(levelname)s] [%(name)s:%(lineno)d] %(message)s"
))
log_handlers.append(console_handler)

# File handler for persistent logs
log_file = "/tmp/mcp_bridge_verbose.log"
try:
    file_handler = logging.FileHandler(log_file)
    file_handler.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] [%(name)s:%(lineno)d] %(message)s"
    ))
    log_handlers.append(file_handler)
except Exception as e:
    print(f"Warning: Could not create log file {log_file}: {e}", file=sys.stderr)

logging.basicConfig(
    level=logging.DEBUG if VERBOSE else getattr(logging, config.LOG_LEVEL.upper()),
    handlers=log_handlers
)
logger = logging.getLogger("MCP-BRIDGE")
logger.setLevel(logging.DEBUG)

# Also set requests library to debug
logging.getLogger("urllib3").setLevel(logging.DEBUG if VERBOSE else logging.WARNING)

# =============================================================================
# STARTUP BANNER
# =============================================================================

def print_banner():
    """Print startup banner"""
    banner = """
╔══════════════════════════════════════════════════════════════════╗
║           MCP-KALI BRIDGE v4 - VERBOSE MODE ENABLED              ║
║                                                                  ║
║  All HTTP requests and responses will be logged in detail.       ║
║  Log file: /tmp/mcp_bridge_verbose.log                          ║
╚══════════════════════════════════════════════════════════════════╝
"""
    print(banner, file=sys.stderr)
    logger.info("=" * 60)
    logger.info("MCP Bridge starting in VERBOSE mode")
    logger.info(f"PID: {os.getpid()}")
    logger.info(f"Python: {sys.version}")
    logger.info(f"Timestamp: {datetime.now().isoformat()}")
    logger.info("=" * 60)

# Default configuration
DEFAULT_KALI_SERVER = "http://localhost:5000"

# =============================================================================
# REQUEST/RESPONSE TRACKING
# =============================================================================

class RequestTracker:
    """Track all requests for debugging"""
    
    def __init__(self):
        self.request_count = 0
        self.total_time = 0
        self.errors = 0
        self.timeouts = 0
        
    def log_request(self, method: str, url: str, data: Any = None):
        self.request_count += 1
        req_id = self.request_count
        logger.info(f"[REQ #{req_id}] ──────────────────────────────────────")
        logger.info(f"[REQ #{req_id}] {method} {url}")
        if data:
            try:
                data_str = json.dumps(data, indent=2, default=str)
                if len(data_str) > 500:
                    data_str = data_str[:500] + "... (truncated)"
                logger.debug(f"[REQ #{req_id}] Body:\n{data_str}")
            except:
                logger.debug(f"[REQ #{req_id}] Body: {data}")
        return req_id
    
    def log_response(self, req_id: int, status_code: int, elapsed: float, data: Any = None, error: str = None):
        if error:
            self.errors += 1
            logger.error(f"[RES #{req_id}] ERROR: {error}")
            logger.error(f"[RES #{req_id}] Elapsed: {elapsed:.3f}s")
        else:
            logger.info(f"[RES #{req_id}] Status: {status_code}")
            logger.info(f"[RES #{req_id}] Elapsed: {elapsed:.3f}s")
            if data and VERBOSE:
                try:
                    data_str = json.dumps(data, indent=2, default=str)
                    if len(data_str) > 1000:
                        data_str = data_str[:1000] + "... (truncated)"
                    logger.debug(f"[RES #{req_id}] Body:\n{data_str}")
                except:
                    logger.debug(f"[RES #{req_id}] Body: {data}")
        self.total_time += elapsed
        logger.info(f"[RES #{req_id}] ──────────────────────────────────────")
    
    def log_timeout(self, req_id: int, timeout: int):
        self.timeouts += 1
        logger.error(f"[RES #{req_id}] TIMEOUT after {timeout}s")
        logger.error(f"[RES #{req_id}] ──────────────────────────────────────")
    
    def get_stats(self):
        return {
            "total_requests": self.request_count,
            "total_time": self.total_time,
            "errors": self.errors,
            "timeouts": self.timeouts,
            "avg_time": self.total_time / max(1, self.request_count)
        }

# Global tracker
tracker = RequestTracker()

# =============================================================================
# KALI TOOLS CLIENT WITH VERBOSE LOGGING
# =============================================================================

class KaliToolsClient:
    """Enhanced client with verbose logging for debugging"""
    
    def __init__(self, server_url: str, api_key: Optional[str] = None, timeout: int = config.REQUEST_TIMEOUT):
        self.server_url = server_url.rstrip("/")
        self.api_key = api_key or config.API_KEY
        self.timeout = timeout
        self.session = requests.Session()
        
        if self.api_key:
            self.session.headers.update({"X-API-Key": self.api_key})
        
        logger.info(f"╔══════════════════════════════════════════════════════════════╗")
        logger.info(f"║ Kali Tools Client Initialized                                ║")
        logger.info(f"╠══════════════════════════════════════════════════════════════╣")
        logger.info(f"║ Server URL: {server_url:<48} ║")
        logger.info(f"║ Timeout: {timeout}s{' ' * (49 - len(str(timeout)))} ║")
        logger.info(f"║ API Key: {'Set' if self.api_key else 'Not set':<50} ║")
        logger.info(f"╚══════════════════════════════════════════════════════════════╝")
        
    def safe_get(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if params is None:
            params = {}
        url = f"{self.server_url}/{endpoint}"
        
        req_id = tracker.log_request("GET", url, params if params else None)
        start_time = time.time()
        
        try:
            logger.debug(f"[REQ #{req_id}] Sending request...")
            response = self.session.get(url, params=params, timeout=self.timeout)
            elapsed = time.time() - start_time
            
            logger.debug(f"[REQ #{req_id}] Response headers: {dict(response.headers)}")
            response.raise_for_status()
            
            result = response.json()
            tracker.log_response(req_id, response.status_code, elapsed, result)
            return result
            
        except requests.exceptions.HTTPError as e:
            elapsed = time.time() - start_time
            error_msg = f"HTTP {e.response.status_code}: {e.response.text[:200]}"
            tracker.log_response(req_id, e.response.status_code, elapsed, error=error_msg)
            return {"error": error_msg, "success": False}
            
        except requests.exceptions.ConnectionError as e:
            elapsed = time.time() - start_time
            error_msg = f"Connection failed: {str(e)[:200]}"
            tracker.log_response(req_id, 0, elapsed, error=error_msg)
            logger.error(f"[REQ #{req_id}] Connection details: server={self.server_url}")
            return {"error": f"Connection failed: Unable to connect to {self.server_url}", "success": False}
            
        except requests.exceptions.Timeout as e:
            tracker.log_timeout(req_id, self.timeout)
            return {"error": f"Request timed out after {self.timeout} seconds", "success": False}
            
        except Exception as e:
            elapsed = time.time() - start_time
            error_msg = f"Unexpected error: {type(e).__name__}: {str(e)[:200]}"
            tracker.log_response(req_id, 0, elapsed, error=error_msg)
            logger.exception(f"[REQ #{req_id}] Full exception traceback:")
            return {"error": f"Unexpected error: {str(e)}", "success": False}

    def safe_post(self, endpoint: str, json_data: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self.server_url}/{endpoint}"
        
        req_id = tracker.log_request("POST", url, json_data)
        start_time = time.time()
        
        try:
            logger.debug(f"[REQ #{req_id}] Sending POST request...")
            response = self.session.post(url, json=json_data, timeout=self.timeout)
            elapsed = time.time() - start_time
            
            logger.debug(f"[REQ #{req_id}] Response headers: {dict(response.headers)}")
            response.raise_for_status()
            
            result = response.json()
            tracker.log_response(req_id, response.status_code, elapsed, result)
            return result
            
        except requests.exceptions.HTTPError as e:
            elapsed = time.time() - start_time
            try:
                error_data = e.response.json()
                error_msg = error_data.get("error", str(e))
            except:
                error_msg = f"HTTP {e.response.status_code}: {e.response.text[:200]}"
            tracker.log_response(req_id, e.response.status_code, elapsed, error=error_msg)
            return {"error": error_msg, "success": False}
            
        except requests.exceptions.ConnectionError as e:
            elapsed = time.time() - start_time
            error_msg = f"Connection failed: {str(e)[:200]}"
            tracker.log_response(req_id, 0, elapsed, error=error_msg)
            logger.error(f"[REQ #{req_id}] Connection details: server={self.server_url}")
            return {"error": f"Connection failed: Unable to connect to {self.server_url}", "success": False}
            
        except requests.exceptions.Timeout as e:
            tracker.log_timeout(req_id, self.timeout)
            return {"error": f"Request timed out after {self.timeout} seconds", "success": False}
            
        except Exception as e:
            elapsed = time.time() - start_time
            error_msg = f"Unexpected error: {type(e).__name__}: {str(e)[:200]}"
            tracker.log_response(req_id, 0, elapsed, error=error_msg)
            logger.exception(f"[REQ #{req_id}] Full exception traceback:")
            return {"error": f"Unexpected error: {str(e)}", "success": False}

    def execute_command(self, command: str, timeout: Optional[int] = None) -> Dict[str, Any]:
        """Execute command with verbose logging"""
        logger.info(f"[EXEC] Command: {command[:100]}{'...' if len(command) > 100 else ''}")
        
        data = {"command": command}
        if timeout:
            data["timeout"] = timeout
        
        # Try v5-style endpoint first
        result = self.safe_post("api/tools/command", data)
        
        error_str = str(result.get("error", "")).lower()
        if "error" in result and ("404" in error_str or "not found" in error_str):
            logger.debug("[EXEC] Falling back to /api/command endpoint")
            result = self.safe_post("api/command", data)
        
        return result
    
    def read_file(self, filepath: str) -> Dict[str, Any]:
        logger.info(f"[FILE] Reading: {filepath}")
        return self.execute_command(f"cat {filepath}", timeout=30)
    
    def list_directory(self, path: str) -> Dict[str, Any]:
        logger.info(f"[DIR] Listing: {path}")
        return self.execute_command(f"ls -la {path}", timeout=30)
    
    def check_health(self) -> Dict[str, Any]:
        logger.info("[HEALTH] Checking server health...")
        return self.safe_get("health")


def setup_mcp_server(kali_client: KaliToolsClient) -> FastMCP:
    """Set up the MCP server with all tool functions and verbose logging"""
    mcp = FastMCP("kali-mcp-v4")
    
    def log_tool_call(tool_name: str, **kwargs):
        """Helper to log tool calls"""
        logger.info(f"[TOOL] ════════════════════════════════════════")
        logger.info(f"[TOOL] Calling: {tool_name}")
        for k, v in kwargs.items():
            v_str = str(v)
            if len(v_str) > 100:
                v_str = v_str[:100] + "..."
            logger.info(f"[TOOL]   {k}: {v_str}")
    
    # ==================== OSINT TOOLS ====================
    
    @mcp.tool()
    def reconng_list_workspaces() -> Dict[str, Any]:
        """List all available Recon-ng workspaces."""
        log_tool_call("reconng_list_workspaces")
        return kali_client.safe_get("api/osint/recon-ng/workspaces")
    
    @mcp.tool()
    def reconng_list_modules() -> Dict[str, Any]:
        """List all available Recon-ng modules."""
        log_tool_call("reconng_list_modules")
        return kali_client.safe_get("api/osint/recon-ng/modules")
    
    @mcp.tool()
    def reconng_execute(module: str, workspace: str = "default", options: Dict[str, Any] = {}, run: bool = True) -> Dict[str, Any]:
        """Execute a Recon-ng module for OSINT gathering."""
        log_tool_call("reconng_execute", module=module, workspace=workspace, options=options, run=run)
        return kali_client.safe_post("api/osint/recon-ng/execute", {"workspace": workspace, "module": module, "options": options, "run": run})
    
    @mcp.tool()
    def reconng_show_data(workspace: str = "default", table: str = "hosts") -> Dict[str, Any]:
        """Show data from a Recon-ng workspace table (hosts, contacts, credentials, domains)."""
        log_tool_call("reconng_show_data", workspace=workspace, table=table)
        return kali_client.safe_post("api/osint/recon-ng/show", {"workspace": workspace, "table": table})
    
    @mcp.tool()
    def theharvester_scan(domain: str, sources: List[str] = ["all"], limit: int = 500, output_file: str = "") -> Dict[str, Any]:
        """Execute theHarvester for email and subdomain enumeration."""
        log_tool_call("theharvester_scan", domain=domain, sources=sources, limit=limit)
        return kali_client.safe_post("api/osint/theHarvester", {"domain": domain, "sources": sources, "limit": limit, "output_file": output_file})
    
    # ==================== PENTESTING TOOLS ====================
    
    @mcp.tool()
    def nmap_scan(target: str, scan_type: str = "-sV", ports: str = "", additional_args: str = "") -> Dict[str, Any]:
        """Execute an Nmap scan against a target."""
        log_tool_call("nmap_scan", target=target, scan_type=scan_type, ports=ports, additional_args=additional_args)
        return kali_client.safe_post("api/tools/nmap", {"target": target, "scan_type": scan_type, "ports": ports, "additional_args": additional_args})

    @mcp.tool()
    def gobuster_scan(url: str, mode: str = "dir", wordlist: str = "/usr/share/wordlists/dirb/common.txt", additional_args: str = "") -> Dict[str, Any]:
        """Execute Gobuster to find directories, DNS subdomains, or virtual hosts."""
        log_tool_call("gobuster_scan", url=url, mode=mode, wordlist=wordlist)
        return kali_client.safe_post("api/tools/gobuster", {"url": url, "mode": mode, "wordlist": wordlist, "additional_args": additional_args})

    @mcp.tool()
    def dirb_scan(url: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt", additional_args: str = "") -> Dict[str, Any]:
        """Execute Dirb web content scanner."""
        log_tool_call("dirb_scan", url=url, wordlist=wordlist)
        return kali_client.safe_post("api/tools/dirb", {"url": url, "wordlist": wordlist, "additional_args": additional_args})

    @mcp.tool()
    def nikto_scan(target: str, additional_args: str = "") -> Dict[str, Any]:
        """Execute Nikto web server scanner."""
        log_tool_call("nikto_scan", target=target, additional_args=additional_args)
        return kali_client.safe_post("api/tools/nikto", {"target": target, "additional_args": additional_args})

    @mcp.tool()
    def sqlmap_scan(url: str, data: str = "", additional_args: str = "") -> Dict[str, Any]:
        """Execute SQLmap SQL injection scanner."""
        log_tool_call("sqlmap_scan", url=url, data=data)
        return kali_client.safe_post("api/tools/sqlmap", {"url": url, "data": data, "additional_args": additional_args})

    @mcp.tool()
    def server_health() -> Dict[str, Any]:
        """Check the health status of the Kali API server including tool availability."""
        log_tool_call("server_health")
        result = kali_client.check_health()
        # Log stats
        stats = tracker.get_stats()
        logger.info(f"[STATS] Total requests: {stats['total_requests']}")
        logger.info(f"[STATS] Total time: {stats['total_time']:.2f}s")
        logger.info(f"[STATS] Errors: {stats['errors']}")
        logger.info(f"[STATS] Timeouts: {stats['timeouts']}")
        return result

    @mcp.tool()
    def execute_command(command: str, timeout: Optional[int] = None) -> Dict[str, Any]:
        """Execute an arbitrary command on the Kali server."""
        log_tool_call("execute_command", command=command, timeout=timeout)
        return kali_client.execute_command(command, timeout)

    @mcp.tool()
    def read_file(filepath: str) -> Dict[str, Any]:
        """Read contents of a file on the Kali server."""
        log_tool_call("read_file", filepath=filepath)
        return kali_client.read_file(filepath)

    @mcp.tool()
    def list_directory(path: str = ".") -> Dict[str, Any]:
        """List contents of a directory on the Kali server."""
        log_tool_call("list_directory", path=path)
        return kali_client.list_directory(path)

    @mcp.tool()
    def write_file(filepath: str, content: str) -> Dict[str, Any]:
        """Write content to a file on the Kali server."""
        log_tool_call("write_file", filepath=filepath, content_length=len(content))
        return kali_client.safe_post("api/files/write", {"filepath": filepath, "content": content})

    # ==================== PLAYBOOK TOOLS ====================
    
    @mcp.tool()
    def playbook_list(tags: Optional[str] = None, page: int = 1, per_page: int = 10) -> Dict[str, Any]:
        """List all available playbooks with pagination."""
        log_tool_call("playbook_list", tags=tags, page=page, per_page=per_page)
        params = {"page": page, "per_page": per_page}
        if tags:
            params["tags"] = tags
        return kali_client.safe_get("api/playbooks", params)

    @mcp.tool()
    def playbook_get_details(playbook_id: str) -> Dict[str, Any]:
        """Get detailed information about a specific playbook."""
        log_tool_call("playbook_get_details", playbook_id=playbook_id)
        return kali_client.safe_get(f"api/playbooks/{playbook_id}")

    @mcp.tool()
    def playbook_execute(playbook_id: str, target: str, workspace: str = "default", params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Execute a complete playbook workflow."""
        log_tool_call("playbook_execute", playbook_id=playbook_id, target=target, workspace=workspace)
        data = {"playbook_id": playbook_id, "target": target, "workspace": workspace}
        if params:
            data["params"] = params
        return kali_client.safe_post("api/playbooks/execute", data)

    @mcp.tool()
    def playbook_list_tags() -> Dict[str, Any]:
        """List all unique tags across all playbooks."""
        log_tool_call("playbook_list_tags")
        return kali_client.safe_get("api/playbooks/tags")

    # ==================== ASYNC JOB TOOLS ====================
    
    @mcp.tool()
    def job_start(command: List[str], stall_timeout: int = 120, max_timeout: int = 3600) -> Dict[str, Any]:
        """Start a long-running async job. Returns immediately with job_id."""
        log_tool_call("job_start", command=command, stall_timeout=stall_timeout, max_timeout=max_timeout)
        return kali_client.safe_post("api/jobs/start", {"command": " ".join(command), "stall_timeout": stall_timeout, "max_timeout": max_timeout})

    @mcp.tool()
    def job_status(job_id: str) -> Dict[str, Any]:
        """Get status of an async job."""
        log_tool_call("job_status", job_id=job_id)
        return kali_client.safe_get(f"api/jobs/{job_id}/status")

    @mcp.tool()
    def job_output(job_id: str, tail: int = 0) -> Dict[str, Any]:
        """Get output from an async job."""
        log_tool_call("job_output", job_id=job_id, tail=tail)
        params = {"tail": tail} if tail else {}
        return kali_client.safe_get(f"api/jobs/{job_id}/output", params)

    @mcp.tool()
    def job_cancel(job_id: str) -> Dict[str, Any]:
        """Cancel a running async job."""
        log_tool_call("job_cancel", job_id=job_id)
        return kali_client.safe_post(f"api/jobs/{job_id}/cancel", {})

    @mcp.tool()
    def job_list(status: Optional[str] = None) -> Dict[str, Any]:
        """List all async jobs, optionally filtered by status."""
        log_tool_call("job_list", status=status)
        params = {"status": status} if status else {}
        return kali_client.safe_get("api/jobs", params)

    # ==================== AGENTIC SESSION TOOLS ====================
    
    @mcp.tool()
    def agentic_session_create(target: str, config: Optional[Dict[str, Any]] = None, playbook_id: Optional[str] = None) -> Dict[str, Any]:
        """Create a new Human-in-the-Loop agentic penetration testing session."""
        log_tool_call("agentic_session_create", target=target, playbook_id=playbook_id)
        data = {"target": target}
        if config:
            data["config"] = config
        if playbook_id:
            data["playbook_id"] = playbook_id
        return kali_client.safe_post("api/agentic/session", data)

    @mcp.tool()
    def agentic_session_get(session_id: str) -> Dict[str, Any]:
        """Get the current state of an agentic session."""
        log_tool_call("agentic_session_get", session_id=session_id)
        return kali_client.safe_get(f"api/agentic/session/{session_id}")

    @mcp.tool()
    def agentic_session_approve(session_id: str, approval_id: str, approved: bool, modified_command: Optional[str] = None, reason: Optional[str] = None) -> Dict[str, Any]:
        """Approve, reject, or modify a pending action in an agentic session."""
        log_tool_call("agentic_session_approve", session_id=session_id, approval_id=approval_id, approved=approved)
        data = {"approval_id": approval_id, "approved": approved}
        if modified_command:
            data["modified_command"] = modified_command
        if reason:
            data["reason"] = reason
        return kali_client.safe_post(f"api/agentic/session/{session_id}/approve", data)

    @mcp.tool()
    def agentic_session_input(session_id: str, content: str) -> Dict[str, Any]:
        """Send human input/guidance to an agentic session."""
        log_tool_call("agentic_session_input", session_id=session_id, content_length=len(content))
        return kali_client.safe_post(f"api/agentic/session/{session_id}/input", {"content": content})

    @mcp.tool()
    def agentic_session_control(session_id: str, action: str) -> Dict[str, Any]:
        """Control an agentic session (pause, resume, stop)."""
        log_tool_call("agentic_session_control", session_id=session_id, action=action)
        return kali_client.safe_post(f"api/agentic/session/{session_id}/control", {"action": action})

    @mcp.tool()
    def agentic_sessions_list() -> Dict[str, Any]:
        """List all agentic sessions."""
        log_tool_call("agentic_sessions_list")
        return kali_client.safe_get("api/agentic/sessions")

    # ==================== ZAP TOOLS ====================
    
    @mcp.tool()
    def zap_start(timeout: int = 120) -> Dict[str, Any]:
        """Start the OWASP ZAP daemon."""
        log_tool_call("zap_start", timeout=timeout)
        return kali_client.safe_post("api/tools/zap/start", {"timeout": timeout})
    
    @mcp.tool()
    def zap_stop() -> Dict[str, Any]:
        """Stop the OWASP ZAP daemon."""
        log_tool_call("zap_stop")
        return kali_client.safe_post("api/tools/zap/stop", {})
    
    @mcp.tool()
    def zap_status() -> Dict[str, Any]:
        """Check if ZAP is running."""
        log_tool_call("zap_status")
        return kali_client.safe_get("api/tools/zap/status")

    @mcp.tool()
    def zap_spider(target: str, max_children: int = 0, recurse: bool = True) -> Dict[str, Any]:
        """Start ZAP spider scan to crawl a target."""
        log_tool_call("zap_spider", target=target, max_children=max_children, recurse=recurse)
        return kali_client.safe_post("api/tools/zap/spider", {"target": target, "max_children": max_children, "recurse": recurse})
    
    @mcp.tool()
    def zap_spider_status(scan_id: Optional[str] = None) -> Dict[str, Any]:
        """Get ZAP spider scan status."""
        log_tool_call("zap_spider_status", scan_id=scan_id)
        params = {"scan_id": scan_id} if scan_id else {}
        return kali_client.safe_get("api/tools/zap/spider/status", params=params)
    
    @mcp.tool()
    def zap_active_scan(target: str, recurse: bool = True, scan_policy: Optional[str] = None) -> Dict[str, Any]:
        """Start ZAP active vulnerability scan."""
        log_tool_call("zap_active_scan", target=target, recurse=recurse, scan_policy=scan_policy)
        data = {"target": target, "recurse": recurse}
        if scan_policy:
            data["scan_policy"] = scan_policy
        return kali_client.safe_post("api/tools/zap/active-scan", data)
    
    @mcp.tool()
    def zap_active_scan_status(scan_id: Optional[str] = None) -> Dict[str, Any]:
        """Get ZAP active scan status."""
        log_tool_call("zap_active_scan_status", scan_id=scan_id)
        params = {"scan_id": scan_id} if scan_id else {}
        return kali_client.safe_get("api/tools/zap/active-scan/status", params=params)
    
    @mcp.tool()
    def zap_alerts(base_url: Optional[str] = None, start: int = 0, count: int = 100, risk_id: Optional[str] = None) -> Dict[str, Any]:
        """Get ZAP scan alerts/findings."""
        log_tool_call("zap_alerts", base_url=base_url, start=start, count=count, risk_id=risk_id)
        params = {"start": start, "count": count}
        if base_url:
            params["base_url"] = base_url
        if risk_id:
            params["risk_id"] = risk_id
        return kali_client.safe_get("api/tools/zap/alerts", params=params)
    
    @mcp.tool()
    def zap_alerts_summary(base_url: Optional[str] = None) -> Dict[str, Any]:
        """Get summary of ZAP alerts by risk level."""
        log_tool_call("zap_alerts_summary", base_url=base_url)
        params = {"base_url": base_url} if base_url else {}
        return kali_client.safe_get("api/tools/zap/alerts/summary", params=params)
    
    @mcp.tool()
    def zap_quick_scan(target: str, output_file: Optional[str] = None) -> Dict[str, Any]:
        """Run ZAP quick scan (spider + active scan)."""
        log_tool_call("zap_quick_scan", target=target, output_file=output_file)
        data = {"target": target}
        if output_file:
            data["output_file"] = output_file
        return kali_client.safe_post("api/tools/zap/quick-scan", data)
    
    @mcp.tool()
    def zap_full_scan(target: str, spider_timeout: int = 300, scan_timeout: int = 1800) -> Dict[str, Any]:
        """Run comprehensive ZAP full scan."""
        log_tool_call("zap_full_scan", target=target, spider_timeout=spider_timeout, scan_timeout=scan_timeout)
        return kali_client.safe_post("api/tools/zap/full-scan", {"target": target, "spider_timeout": spider_timeout, "scan_timeout": scan_timeout})
    
    @mcp.tool()
    def zap_report(output_path: str = "/tmp/zap_report.html", report_type: str = "html") -> Dict[str, Any]:
        """Generate ZAP scan report."""
        log_tool_call("zap_report", output_path=output_path, report_type=report_type)
        return kali_client.safe_post("api/tools/zap/report", {"output_path": output_path, "report_type": report_type})

    # ==================== AIRCRACK TOOLS ====================
    
    @mcp.tool()
    def aircrack_monitor_start(interface: str = "wlan0") -> Dict[str, Any]:
        """Start monitor mode on a wireless interface."""
        log_tool_call("aircrack_monitor_start", interface=interface)
        return kali_client.safe_post("api/tools/aircrack/monitor/start", {"interface": interface})
    
    @mcp.tool()
    def aircrack_monitor_stop(interface: str = "wlan0mon") -> Dict[str, Any]:
        """Stop monitor mode on a wireless interface."""
        log_tool_call("aircrack_monitor_stop", interface=interface)
        return kali_client.safe_post("api/tools/aircrack/monitor/stop", {"interface": interface})
    
    @mcp.tool()
    def aircrack_scan_networks(interface: str = "wlan0mon", duration: int = 30, channel: Optional[int] = None) -> Dict[str, Any]:
        """Scan for wireless networks using airodump-ng."""
        log_tool_call("aircrack_scan_networks", interface=interface, duration=duration, channel=channel)
        data = {"interface": interface, "duration": duration}
        if channel:
            data["channel"] = channel
        return kali_client.safe_post("api/tools/aircrack/scan", data)
    
    @mcp.tool()
    def aircrack_deauth(bssid: str, interface: str, client: Optional[str] = None, count: int = 10) -> Dict[str, Any]:
        """Send deauthentication packets to a target (requires authorization)."""
        log_tool_call("aircrack_deauth", bssid=bssid, interface=interface, client=client, count=count)
        data = {"bssid": bssid, "interface": interface, "count": count}
        if client:
            data["client"] = client
        return kali_client.safe_post("api/tools/aircrack/deauth", data)
    
    @mcp.tool()
    def aircrack_crack(capture_file: str, wordlist: str = "/usr/share/wordlists/rockyou.txt", bssid: Optional[str] = None) -> Dict[str, Any]:
        """Crack WPA/WPA2 password from a capture file."""
        log_tool_call("aircrack_crack", capture_file=capture_file, wordlist=wordlist, bssid=bssid)
        data = {"capture_file": capture_file, "wordlist": wordlist}
        if bssid:
            data["bssid"] = bssid
        return kali_client.safe_post("api/tools/aircrack/crack", data)
    
    @mcp.tool()
    def aircrack_health() -> Dict[str, Any]:
        """Check aircrack-ng installation and available tools."""
        log_tool_call("aircrack_health")
        return kali_client.safe_get("api/tools/aircrack/health")

    # ==================== HASHCAT TOOLS ====================
    
    @mcp.tool()
    def hashcat_dictionary(hash_file: str, wordlist: str = "/usr/share/wordlists/rockyou.txt", hash_type: int = 0, rules: Optional[str] = None) -> Dict[str, Any]:
        """Run hashcat dictionary attack."""
        log_tool_call("hashcat_dictionary", hash_file=hash_file, wordlist=wordlist, hash_type=hash_type)
        data = {"hash_file": hash_file, "wordlist": wordlist, "hash_type": hash_type}
        if rules:
            data["rules"] = rules
        return kali_client.safe_post("api/tools/hashcat/dictionary", data)
    
    @mcp.tool()
    def hashcat_bruteforce(hash_file: str, mask: str = "?a?a?a?a?a?a", hash_type: int = 0) -> Dict[str, Any]:
        """Run hashcat brute force attack with mask."""
        log_tool_call("hashcat_bruteforce", hash_file=hash_file, mask=mask, hash_type=hash_type)
        return kali_client.safe_post("api/tools/hashcat/bruteforce", {"hash_file": hash_file, "mask": mask, "hash_type": hash_type})
    
    @mcp.tool()
    def hashcat_show_cracked(hash_file: str, hash_type: int = 0) -> Dict[str, Any]:
        """Show cracked hashes from a hashcat session."""
        log_tool_call("hashcat_show_cracked", hash_file=hash_file, hash_type=hash_type)
        return kali_client.safe_post("api/tools/hashcat/cracked", {"hash_file": hash_file, "hash_type": hash_type})
    
    @mcp.tool()
    def hashcat_identify(hash_value: str) -> Dict[str, Any]:
        """Identify the type of a hash."""
        log_tool_call("hashcat_identify", hash_value=hash_value[:20])
        return kali_client.safe_post("api/tools/hashcat/identify", {"hash": hash_value})
    
    @mcp.tool()
    def hashcat_benchmark(hash_type: Optional[int] = None) -> Dict[str, Any]:
        """Run hashcat benchmark to test cracking speed."""
        log_tool_call("hashcat_benchmark", hash_type=hash_type)
        data = {}
        if hash_type is not None:
            data["hash_type"] = hash_type
        return kali_client.safe_post("api/tools/hashcat/benchmark", data)
    
    @mcp.tool()
    def hashcat_health() -> Dict[str, Any]:
        """Check hashcat installation status."""
        log_tool_call("hashcat_health")
        return kali_client.safe_get("api/tools/hashcat/health")

    return mcp


def parse_args():
    parser = argparse.ArgumentParser(description="Run the Enhanced Kali MCP Client v4 (VERBOSE)")
    parser.add_argument("--server", type=str, default=DEFAULT_KALI_SERVER, help=f"Kali API server URL (default: {DEFAULT_KALI_SERVER})")
    parser.add_argument("--api-key", type=str, default=config.API_KEY, help="API key for authentication")
    parser.add_argument("--timeout", type=int, default=config.REQUEST_TIMEOUT, help=f"Request timeout in seconds (default: {config.REQUEST_TIMEOUT})")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging (already enabled by default in verbose mode)")
    parser.add_argument("--quiet", action="store_true", help="Reduce verbosity")
    return parser.parse_args()


def main():
    global VERBOSE
    
    args = parse_args()
    
    if args.quiet:
        VERBOSE = False
        logger.setLevel(logging.INFO)
    
    print_banner()
    
    logger.info(f"Connecting to Kali API server: {args.server}")
    logger.info(f"Request timeout: {args.timeout}s")
    
    kali_client = KaliToolsClient(args.server, args.api_key, args.timeout)
    
    logger.info("Testing connection to Kali API server...")
    health = kali_client.check_health()
    
    if "error" in health:
        logger.warning(f"⚠ Unable to connect to Kali API server at {args.server}")
        logger.warning(f"  Error: {health['error']}")
        logger.warning("MCP server will start, but tool execution may fail")
    else:
        logger.info(f"✓ Successfully connected to Kali API server")
        version = health.get('data', {}).get('version') or health.get('version', 'unknown')
        status = health.get('data', {}).get('status') or health.get('status', 'unknown')
        logger.info(f"  Server version: {version}")
        logger.info(f"  Health status: {status}")
        
        capabilities = health.get("capabilities", {})
        if capabilities.get("pentesting"):
            logger.info("  ✓ Pentesting tools available")
        if capabilities.get("osint"):
            logger.info("  ✓ OSINT tools available")
        if capabilities.get("playbooks"):
            logger.info("  ✓ Playbooks available")
    
    mcp = setup_mcp_server(kali_client)
    
    logger.info("=" * 60)
    logger.info("Starting MCP server - VERBOSE MODE")
    logger.info("All tool calls and HTTP requests will be logged")
    logger.info(f"Log file: {log_file}")
    logger.info("=" * 60)
    
    mcp.run()


if __name__ == "__main__":
    main()
