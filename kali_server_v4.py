#!/usr/bin/env python3

"""
Enhanced MCP Kali Server v4 with Security Improvements
- Fixed command injection vulnerabilities
- Added input validation
- Added authentication/authorization
- Added rate limiting
- Improved error handling
- Added logging and monitoring
"""

import argparse
import json
import logging
import os
import subprocess
import sys
import traceback
import threading
import shlex
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
from functools import lru_cache
from flask import Flask, request, jsonify, Response, stream_with_context
from flask_sock import Sock
from flask_cors import CORS

# Load environment variables from .env file
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # dotenv not installed, use system env vars

# Import our new modules
from config import config
from validation import (
    validate_target, validate_port_range, validate_workspace_name,
    validate_module_name, validate_wordlist_path, ValidationError,
    validate_and_sanitize_target
)
from security import (
    require_api_key, log_request, SecurityHeaders,
    sanitize_error_message
)

# Error handling decorator
from functools import wraps

def handle_errors(func):
    """Decorator to handle errors in Flask route handlers"""
    @wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except ValidationError as e:
            return jsonify({"success": False, "error": str(e), "error_type": "ValidationError"}), 400
        except Exception as e:
            import traceback
            traceback.print_exc()
            return jsonify({"success": False, "error": str(e), "error_type": type(e).__name__}), 500
    wrapper.__name__ = func.__name__
    return wrapper


# Async job manager
try:
    from job_manager import job_manager
    ASYNC_JOBS_AVAILABLE = True
except ImportError:
    ASYNC_JOBS_AVAILABLE = False

# Import agentic session manager
try:
    from agentic_session import session_manager, AgenticSession, SessionStatus
    import queue
    AGENTIC_SESSIONS_AVAILABLE = True
except ImportError as e:
    print(f"Warning: Agentic sessions not available: {e}")
    AGENTIC_SESSIONS_AVAILABLE = False
    session_manager = None
    job_manager = None

# Import agent executor for AI-guided pentesting
try:
    from agent_executor import AgentExecutor, start_agent_for_session, TOOL_DEFINITIONS
    AGENT_EXECUTOR_AVAILABLE = True
except ImportError as e:
    print(f"Warning: Agent executor not available: {e}")
    AGENT_EXECUTOR_AVAILABLE = False

# Import OpenAI chat service
try:
    from openai_proxy import openai_chat_service, IPPSY_SYSTEM_PROMPT
    OPENAI_CHAT_AVAILABLE = True
except ImportError as e:
    print(f"Warning: OpenAI chat service not available: {e}")
    OPENAI_CHAT_AVAILABLE = False
    openai_chat_service = None
    IPPSY_SYSTEM_PROMPT = ""

# Configure logging
log_handlers = [logging.StreamHandler(sys.stdout)]
if config.LOG_FILE:
    log_handlers.append(logging.FileHandler(config.LOG_FILE))

logging.basicConfig(
    level=getattr(logging, config.LOG_LEVEL.upper()),
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
    handlers=log_handlers
)
logger = logging.getLogger(__name__)

# Import playbook engine
try:
    from playbook_engine import PlaybookEngine
    PLAYBOOKS_AVAILABLE = True
except ImportError as e:
    print(f"Warning: Playbook engine not available: {e}")
    PLAYBOOKS_AVAILABLE = False

app = Flask(__name__)

# Enable CORS for frontend integration
CORS(app, resources={
    r"/api/*": {
        "origins": "*",
        "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        "allow_headers": ["Content-Type", "X-API-Key", "Authorization"]
    },
    r"/health/*": {"origins": "*"},
    r"/health": {"origins": "*"}
})

# WebSocket support for agentic sessions
sock = Sock(app)

# Apply memory buffer configuration (MAX_CONTENT_LENGTH, MAX_FORM_MEMORY_SIZE, etc.)
app.config.update(config.get_flask_config())

# Add security headers
SecurityHeaders(app)

# Add rate limiting if enabled
if config.RATE_LIMIT_ENABLED:
    try:
        from flask_limiter import Limiter
        from flask_limiter.util import get_remote_address
        
        limiter = Limiter(
            app=app,
            key_func=get_remote_address,
            default_limits=[
                f"{config.RATE_LIMIT_PER_DAY} per day",
                f"{config.RATE_LIMIT_PER_HOUR} per hour"
            ],
            storage_uri="memory://"
        )
        logger.info("Rate limiting enabled")
    except ImportError:
        logger.warning("flask-limiter not installed. Rate limiting disabled. Install with: pip install flask-limiter")
        limiter = None
else:
    limiter = None


# Initialize database and register blueprint
DB_AVAILABLE = False
try:
    from db_endpoints import db_blueprint, init_database
    app.register_blueprint(db_blueprint, url_prefix='/api/db')
    if init_database():
        DB_AVAILABLE = True
        logger.info("Database endpoints registered at /api/db")
    else:
        logger.warning("Database initialization failed - endpoints registered but may not work")
except ImportError as e:
    logger.warning(f"Database module not available: {e}")
except Exception as e:
    logger.error(f"Database initialization error: {e}")

# Initialize playbook engine
playbook_engine = None


class ToolExecutionError(Exception):
    """Custom exception for tool execution failures"""
    pass


class CommandExecutor:
    """Enhanced class to handle command execution with better security and timeout management"""
    
    def __init__(self, command: List[str], timeout: int = config.COMMAND_TIMEOUT):
        """
        Initialize CommandExecutor.
        
        Args:
            command: List of command arguments (safer than string)
            timeout: Execution timeout in seconds
        """
        self.command = command
        self.timeout = timeout
        self.process: Optional[subprocess.Popen] = None
        self.stdout_data: str = ""
        self.stderr_data: str = ""
        self.stdout_thread: Optional[threading.Thread] = None
        self.stderr_thread: Optional[threading.Thread] = None
        self.return_code: Optional[int] = None
        self.timed_out: bool = False
        self._lock = threading.Lock()
    
    def _read_stdout(self):
        """Thread function to continuously read stdout"""
        try:
            for line in iter(self.process.stdout.readline, ''):
                with self._lock:
                    self.stdout_data += line
        except Exception as e:
            logger.error(f"Error reading stdout: {e}")
    
    def _read_stderr(self):
        """Thread function to continuously read stderr"""
        try:
            for line in iter(self.process.stderr.readline, ''):
                with self._lock:
                    self.stderr_data += line
        except Exception as e:
            logger.error(f"Error reading stderr: {e}")
    
    def execute(self) -> Dict[str, Any]:
        """
        Execute the command and handle timeout gracefully.
        
        Returns:
            Dict containing execution results
        """
        logger.info(f"Executing command: {' '.join(self.command)}")
        
        try:
            self.process = subprocess.Popen(
                self.command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1
            )
            
            # Start threads to read output continuously
            self.stdout_thread = threading.Thread(target=self._read_stdout)
            self.stderr_thread = threading.Thread(target=self._read_stderr)
            self.stdout_thread.daemon = True
            self.stderr_thread.daemon = True
            self.stdout_thread.start()
            self.stderr_thread.start()
            
            # Wait for the process to complete or timeout
            try:
                self.return_code = self.process.wait(timeout=self.timeout)
                self.stdout_thread.join(timeout=5)
                self.stderr_thread.join(timeout=5)
            except subprocess.TimeoutExpired:
                self.timed_out = True
                logger.warning(f"Command timed out after {self.timeout} seconds. Terminating process.")
                
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    logger.warning("Process not responding to termination. Killing.")
                    self.process.kill()
                
                self.return_code = -1
            
            success = True if self.timed_out and (self.stdout_data or self.stderr_data) else (self.return_code == 0)
            
            return {
                "stdout": self.stdout_data,
                "stderr": self.stderr_data,
                "return_code": self.return_code,
                "success": success,
                "timed_out": self.timed_out,
                "partial_results": self.timed_out and (self.stdout_data or self.stderr_data)
            }
        
        except Exception as e:
            logger.error(f"Error executing command: {str(e)}")
            logger.error(traceback.format_exc())
            return {
                "stdout": self.stdout_data,
                "stderr": f"Error executing command: {str(e)}\n{self.stderr_data}",
                "return_code": -1,
                "success": False,
                "timed_out": False,
                "partial_results": bool(self.stdout_data or self.stderr_data)
            }


def execute_command(command: List[str], timeout: int = config.COMMAND_TIMEOUT) -> Dict[str, Any]:
    """
    Execute a shell command safely using list arguments.
    
    Args:
        command: List of command arguments
        timeout: Execution timeout
        
    Returns:
        Dict containing execution results
    """
    executor = CommandExecutor(command, timeout)
    return executor.execute()

def playbook_tool_executor(tool: str, params: Dict[str, Any], target: str, timeout: int) -> Dict[str, Any]:
    """
    Execute a tool for the playbook engine.
    
    Maps tool names to actual command execution.
    
    Args:
        tool: Tool name (nmap, gobuster, nikto, sqlmap, etc.)
        params: Tool parameters
        target: Target URL/IP
        timeout: Execution timeout
        
    Returns:
        Dict with success, stdout, stderr, return_code
    """
    logger.info(f"Playbook executor: {tool} -> {target} (timeout: {timeout}s)")
    
    try:
        if tool == 'nmap':
            scan_type = params.get('scan_type', '-sV')
            ports = params.get('ports', '')
            additional_args = params.get('additional_args', '-T4 -Pn')
            
            # Extract host from URL if needed
            if target.startswith('http'):
                from urllib.parse import urlparse
                parsed = urlparse(target)
                host = parsed.hostname
                port = parsed.port or (443 if parsed.scheme == 'https' else 80)
                if not ports:
                    ports = str(port)
            else:
                host = target
            
            command = ['nmap'] + scan_type.split()
            if ports:
                command.extend(['-p', ports])
            if additional_args:
                command.extend(shlex.split(additional_args))
            command.append(host)
            
        elif tool == 'gobuster':
            mode = params.get('mode', 'dir')
            wordlist = params.get('wordlist', '/usr/share/wordlists/dirb/common.txt')
            additional_args = params.get('additional_args', '')
            
            command = ['gobuster', mode, '-u', target, '-w', wordlist]
            if additional_args:
                command.extend(shlex.split(additional_args))
                
        elif tool == 'nikto':
            additional_args = params.get('additional_args', '')
            command = ['nikto', '-h', target]
            if additional_args:
                command.extend(shlex.split(additional_args))
                
        elif tool == 'sqlmap':
            additional_args = params.get('additional_args', '--batch')
            data = params.get('data', '')
            command = ['sqlmap', '-u', target]
            if data:
                command.extend(['--data', data])
            if additional_args:
                command.extend(shlex.split(additional_args))
                
        elif tool == 'dirb':
            wordlist = params.get('wordlist', '/usr/share/wordlists/dirb/common.txt')
            additional_args = params.get('additional_args', '')
            command = ['dirb', target, wordlist]
            if additional_args:
                command.extend(shlex.split(additional_args))
                
        else:
            return {
                'success': False,
                'stdout': '',
                'stderr': f'Unknown tool: {tool}',
                'return_code': -1
            }
        
        logger.info(f"Executing command: {' '.join(command)}")
        return execute_command(command, timeout)
        
    except Exception as e:
        logger.error(f"Tool executor error: {e}")
        return {
            'success': False,
            'stdout': '',
            'stderr': str(e),
            'return_code': -1
        }




# ==================== ERROR HANDLERS ====================

@app.errorhandler(ValidationError)
def handle_validation_error(e):
    """Handle validation errors"""
    logger.warning(f"Validation error: {str(e)}")
    return jsonify({"error": str(e)}), 400


@app.errorhandler(ToolExecutionError)
def handle_tool_execution_error(e):
    """Handle tool execution errors"""
    logger.error(f"Tool execution error: {str(e)}")
    return jsonify({"error": sanitize_error_message(str(e))}), 500


@app.errorhandler(500)
def handle_internal_error(e):
    """Handle internal server errors"""
    logger.error(f"Internal server error: {str(e)}")
    return jsonify({"error": "Internal server error"}), 500


# ==================== GENERIC ENDPOINTS ====================

@app.route("/api/command", methods=["POST"])
@require_api_key
@log_request
def generic_command():
    """Execute any command provided in the request."""
    try:
        params = request.json
        command_str = params.get("command", "")
        timeout = params.get("timeout", config.COMMAND_TIMEOUT)
        
        if not command_str:
            raise ValidationError("Command parameter is required")
        
        # Parse command safely using shlex
        command_list = shlex.split(command_str)
        
        result = execute_command(command_list, timeout)
        return jsonify(result)
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Error in command endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        raise ToolExecutionError(str(e))


@app.route("/api/tools/command", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def tools_command():
    """
    Execute any command provided in the request.
    This is the v5-style endpoint that mirrors /api/command for compatibility.
    """
    params = request.json
    command_str = params.get("command", "")
    timeout = params.get("timeout", config.COMMAND_TIMEOUT)
    
    if not command_str:
        raise ValidationError("Command parameter is required")
    
    # Parse command safely using shlex
    command_list = shlex.split(command_str)
    
    result = execute_command(command_list, timeout)
    return jsonify(result)


# ==================== OSINT TOOLS ====================

@app.route("/api/osint/recon-ng/workspaces", methods=["GET"])
@require_api_key
@log_request
def reconng_list_workspaces():
    """List all Recon-ng workspaces"""
    try:
        command = ["recon-ng", "-C", "workspaces list", "-x"]
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error listing Recon-ng workspaces: {str(e)}")
        raise ToolExecutionError(str(e))


@app.route("/api/osint/recon-ng/modules", methods=["GET"])
@require_api_key
@log_request
def reconng_list_modules():
    """List all available Recon-ng modules"""
    try:
        command = ["recon-ng", "-C", "modules search", "-x"]
        result = execute_command(command)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Error listing Recon-ng modules: {str(e)}")
        raise ToolExecutionError(str(e))


@app.route("/api/osint/recon-ng/execute", methods=["POST"])
@require_api_key
@log_request
def reconng_execute_module():
    """Execute a Recon-ng module with specified options."""
    try:
        params = request.json
        workspace = params.get("workspace", "default")
        module = params.get("module", "")
        options = params.get("options", {})
        run_module = params.get("run", True)
        
        # Validate inputs
        if not module:
            raise ValidationError("Module parameter is required")
        
        if not validate_workspace_name(workspace):
            raise ValidationError(f"Invalid workspace name: {workspace}")
        
        if not validate_module_name(module):
            raise ValidationError(f"Invalid module name: {module}")
        
        # Build Recon-ng command sequence safely
        commands = [
            f"workspaces select {workspace}",
            f"modules load {module}"
        ]
        
        # Add options (validate each)
        for key, value in options.items():
            if not validate_module_name(key):
                raise ValidationError(f"Invalid option key: {key}")
            # Sanitize value
            value_str = str(value).replace("'", "\\'")
            commands.append(f"options set {key} {value_str}")
        
        if run_module:
            commands.append("run")
        
        command_string = "; ".join(commands)
        command_list = ["recon-ng", "-C", command_string, "-x"]
        
        result = execute_command(command_list, timeout=900)
        return jsonify(result)
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Error executing Recon-ng module: {str(e)}")
        raise ToolExecutionError(str(e))


# Continue with more endpoints...
# (I'll create the rest in the next file to avoid hitting token limits)


@app.route("/api/osint/recon-ng/show", methods=["POST"])
@require_api_key
@log_request
def reconng_show_data():
    """Show data from Recon-ng workspace tables."""
    try:
        params = request.json
        workspace = params.get("workspace", "default")
        table = params.get("table", "hosts")
        
        if not validate_workspace_name(workspace):
            raise ValidationError(f"Invalid workspace name: {workspace}")
        
        command = ["recon-ng", "-w", workspace, "-C", f"show {table}", "-x"]
        result = execute_command(command)
        return jsonify(result)
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Error showing Recon-ng data: {str(e)}")
        raise ToolExecutionError(str(e))


@app.route("/api/osint/theharvester", methods=["POST"])
@require_api_key
@log_request
def theharvester_scan():
    """Execute theHarvester for email and subdomain enumeration."""
    try:
        params = request.json
        domain = params.get("domain", "")
        sources = params.get("sources", ["all"])
        limit = params.get("limit", 500)
        output_file = params.get("output_file", "")
        
        # Validate domain
        domain = validate_and_sanitize_target(domain)
        
        # Build theHarvester command safely
        command = ["theHarvester", "-d", domain, "-b", ",".join(sources), "-l", str(limit)]
        
        if output_file and validate_wordlist_path(output_file):
            command.extend(["-f", output_file])
        
        result = execute_command(command, timeout=600)
        return jsonify(result)
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Error executing theHarvester: {str(e)}")
        raise ToolExecutionError(str(e))


# ==================== PENTESTING TOOLS ====================

@app.route("/api/tools/nmap", methods=["POST"])
@require_api_key
@log_request
def nmap():
    """Execute nmap scan with the provided parameters."""
    try:
        params = request.json
        target = params.get("target", "")
        scan_type = params.get("scan_type", "-sV")
        ports = params.get("ports", "")
        additional_args = params.get("additional_args", "-T4 -Pn")
        
        # Validate target
        target = validate_and_sanitize_target(target)
        
        # Validate ports
        if ports and not validate_port_range(ports):
            raise ValidationError(f"Invalid port range: {ports}")
        
        # Build command safely
        command = ["nmap"]
        
        # Add scan type
        for arg in scan_type.split():
            command.append(arg)
        
        # Add ports
        if ports:
            command.extend(["-p", ports])
        
        # Add additional args
        if additional_args:
            for arg in shlex.split(additional_args):
                command.append(arg)
        
        # Add target
        command.append(target)
        
        result = execute_command(command)
        return jsonify(result)
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Error in nmap endpoint: {str(e)}")
        raise ToolExecutionError(str(e))


@app.route("/api/tools/gobuster", methods=["POST"])
@require_api_key
@log_request
def gobuster():
    """Execute gobuster with the provided parameters."""
    try:
        params = request.json
        url = params.get("url", "")
        mode = params.get("mode", "dir")
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        additional_args = params.get("additional_args", "")
        
        # Validate inputs
        if not url:
            raise ValidationError("URL parameter is required")
        
        if mode not in ["dir", "dns", "fuzz", "vhost"]:
            raise ValidationError(f"Invalid mode: {mode}")
        
        if not validate_wordlist_path(wordlist):
            raise ValidationError(f"Invalid wordlist path: {wordlist}")
        
        # Build command safely
        command = ["gobuster", mode, "-u", url, "-w", wordlist]
        
        if additional_args:
            for arg in shlex.split(additional_args):
                command.append(arg)
        
        result = execute_command(command)
        return jsonify(result)
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Error in gobuster endpoint: {str(e)}")
        raise ToolExecutionError(str(e))


@app.route("/api/tools/dirb", methods=["POST"])
@require_api_key
@log_request
def dirb():
    """Execute dirb with the provided parameters."""
    try:
        params = request.json
        url = params.get("url", "")
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        additional_args = params.get("additional_args", "")
        
        if not url:
            raise ValidationError("URL parameter is required")
        
        if not validate_wordlist_path(wordlist):
            raise ValidationError(f"Invalid wordlist path: {wordlist}")
        
        command = ["dirb", url, wordlist]
        
        if additional_args:
            for arg in shlex.split(additional_args):
                command.append(arg)
        
        result = execute_command(command)
        return jsonify(result)
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Error in dirb endpoint: {str(e)}")
        raise ToolExecutionError(str(e))


@app.route("/api/tools/nikto", methods=["POST"])
@require_api_key
@log_request
def nikto():
    """Execute nikto with the provided parameters."""
    try:
        params = request.json
        target = params.get("target", "")
        additional_args = params.get("additional_args", "")
        
        if not target:
            raise ValidationError("Target parameter is required")
        
        command = ["nikto", "-h", target]
        
        if additional_args:
            for arg in shlex.split(additional_args):
                command.append(arg)
        
        result = execute_command(command)
        return jsonify(result)
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Error in nikto endpoint: {str(e)}")
        raise ToolExecutionError(str(e))


@app.route("/api/tools/sqlmap", methods=["POST"])
@require_api_key
@log_request
def sqlmap():
    """Execute sqlmap with the provided parameters."""
    try:
        params = request.json
        url = params.get("url", "")
        data = params.get("data", "")
        additional_args = params.get("additional_args", "")
        
        if not url:
            raise ValidationError("URL parameter is required")
        
        command = ["sqlmap", "-u", url]
        
        if data:
            command.extend(["--data", data])
        
        if additional_args:
            for arg in shlex.split(additional_args):
                command.append(arg)
        
        result = execute_command(command)
        return jsonify(result)
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Error in sqlmap endpoint: {str(e)}")
        raise ToolExecutionError(str(e))



# ==================== AIRCRACK-NG TOOLS ====================

try:
    from aircrack_tools import (
        aircrack_start_monitor, aircrack_stop_monitor, aircrack_scan_networks,
        aircrack_deauth_attack, aircrack_crack_password, aircrack_health_check
    )
    AIRCRACK_AVAILABLE = True
except ImportError as e:
    logger.warning(f"Aircrack tools not available: {e}")
    AIRCRACK_AVAILABLE = False


@app.route("/api/tools/aircrack/monitor/start", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def aircrack_monitor_start():
    """Start monitor mode on a wireless interface."""
    if not AIRCRACK_AVAILABLE:
        return jsonify({"error": "Aircrack tools not available"}), 503
    params = request.json
    interface = params.get("interface", "wlan0")
    result = aircrack_start_monitor(interface)
    return jsonify(result)


@app.route("/api/tools/aircrack/monitor/stop", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def aircrack_monitor_stop():
    """Stop monitor mode on a wireless interface."""
    if not AIRCRACK_AVAILABLE:
        return jsonify({"error": "Aircrack tools not available"}), 503
    params = request.json
    interface = params.get("interface", "wlan0mon")
    result = aircrack_stop_monitor(interface)
    return jsonify(result)


@app.route("/api/tools/aircrack/scan", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def aircrack_scan():
    """Scan for wireless networks."""
    if not AIRCRACK_AVAILABLE:
        return jsonify({"error": "Aircrack tools not available"}), 503
    params = request.json
    interface = params.get("interface", "wlan0mon")
    duration = params.get("duration", 30)
    channel = params.get("channel")
    output_prefix = params.get("output_prefix", "/tmp/airodump")
    result = aircrack_scan_networks(interface, duration, channel, output_prefix)
    return jsonify(result)


@app.route("/api/tools/aircrack/deauth", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def aircrack_deauth():
    """Send deauthentication packets to a target."""
    if not AIRCRACK_AVAILABLE:
        return jsonify({"error": "Aircrack tools not available"}), 503
    params = request.json
    interface = params.get("interface", "wlan0mon")
    bssid = params.get("bssid", "")
    client = params.get("client")
    count = params.get("count", 10)
    if not bssid:
        raise ValidationError("BSSID is required")
    result = aircrack_deauth_attack(interface, bssid, client, count)
    return jsonify(result)


@app.route("/api/tools/aircrack/crack", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def aircrack_crack():
    """Crack WPA/WPA2 password from capture file."""
    if not AIRCRACK_AVAILABLE:
        return jsonify({"error": "Aircrack tools not available"}), 503
    params = request.json
    capture_file = params.get("capture_file", "")
    wordlist = params.get("wordlist", "/usr/share/wordlists/rockyou.txt")
    bssid = params.get("bssid")
    if not capture_file:
        raise ValidationError("Capture file is required")
    result = aircrack_crack_password(capture_file, wordlist, bssid)
    return jsonify(result)


@app.route("/api/tools/aircrack/health", methods=["GET"])
@require_api_key
@log_request
def aircrack_health():
    """Check aircrack-ng installation status."""
    if not AIRCRACK_AVAILABLE:
        return jsonify({"error": "Aircrack tools not available"}), 503
    return jsonify(aircrack_health_check())


# ==================== HASHCAT TOOLS ====================

try:
    from hashcat_tools import (
        hashcat_dictionary_attack, hashcat_brute_force, hashcat_get_cracked,
        hashcat_performance_test, hashcat_health_check, hashcat_identify_hash
    )
    HASHCAT_AVAILABLE = True
except ImportError as e:
    logger.warning(f"Hashcat tools not available: {e}")
    HASHCAT_AVAILABLE = False


@app.route("/api/tools/hashcat/dictionary", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def hashcat_dict():
    """Run dictionary attack with hashcat."""
    if not HASHCAT_AVAILABLE:
        return jsonify({"error": "Hashcat tools not available"}), 503
    params = request.json
    hash_file = params.get("hash_file", "")
    wordlist = params.get("wordlist", "/usr/share/wordlists/rockyou.txt")
    hash_type = params.get("hash_type", 0)
    rules = params.get("rules")
    if not hash_file:
        raise ValidationError("Hash file is required")
    result = hashcat_dictionary_attack(hash_file, wordlist, hash_type, rules)
    return jsonify(result)


@app.route("/api/tools/hashcat/bruteforce", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def hashcat_brute():
    """Run brute force attack with hashcat."""
    if not HASHCAT_AVAILABLE:
        return jsonify({"error": "Hashcat tools not available"}), 503
    params = request.json
    hash_file = params.get("hash_file", "")
    mask = params.get("mask", "?a?a?a?a?a?a")
    hash_type = params.get("hash_type", 0)
    if not hash_file:
        raise ValidationError("Hash file is required")
    result = hashcat_brute_force(hash_file, mask, hash_type)
    return jsonify(result)


@app.route("/api/tools/hashcat/cracked", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def hashcat_show():
    """Show cracked hashes from a hashcat session."""
    if not HASHCAT_AVAILABLE:
        return jsonify({"error": "Hashcat tools not available"}), 503
    params = request.json
    hash_file = params.get("hash_file", "")
    hash_type = params.get("hash_type", 0)
    if not hash_file:
        raise ValidationError("Hash file is required")
    result = hashcat_get_cracked(hash_file, hash_type)
    return jsonify(result)


@app.route("/api/tools/hashcat/identify", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def hashcat_identify():
    """Identify hash type."""
    if not HASHCAT_AVAILABLE:
        return jsonify({"error": "Hashcat tools not available"}), 503
    params = request.json
    hash_value = params.get("hash", "")
    if not hash_value:
        raise ValidationError("Hash value is required")
    result = hashcat_identify_hash(hash_value)
    return jsonify(result)


@app.route("/api/tools/hashcat/benchmark", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def hashcat_bench():
    """Run hashcat benchmark."""
    if not HASHCAT_AVAILABLE:
        return jsonify({"error": "Hashcat tools not available"}), 503
    params = request.json
    hash_type = params.get("hash_type")
    result = hashcat_performance_test(hash_type)
    return jsonify(result)


@app.route("/api/tools/hashcat/health", methods=["GET"])
@require_api_key
@log_request
def hashcat_health():
    """Check hashcat installation status."""
    if not HASHCAT_AVAILABLE:
        return jsonify({"error": "Hashcat tools not available"}), 503
    return jsonify(hashcat_health_check())


# ==================== OWASP ZAP TOOLS ====================

try:
    from zap_manager import get_zap_manager, ZAPManager
    ZAP_AVAILABLE = True
    zap_instance = None
except ImportError as e:
    logger.warning(f"ZAP manager not available: {e}")
    ZAP_AVAILABLE = False
    zap_instance = None


def get_zap() -> ZAPManager:
    """Get or create ZAP manager instance."""
    global zap_instance
    if zap_instance is None:
        zap_instance = get_zap_manager()
    return zap_instance


@app.route("/api/tools/zap/start", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def zap_start():
    """Start ZAP daemon."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    params = request.json or {}
    timeout = params.get("timeout", 120)
    result = get_zap().start_daemon(timeout)
    return jsonify(result)


@app.route("/api/tools/zap/stop", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def zap_stop():
    """Stop ZAP daemon."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    result = get_zap().stop_daemon()
    return jsonify(result)


@app.route("/api/tools/zap/status", methods=["GET"])
@require_api_key
@log_request
def zap_status():
    """Check if ZAP is running."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    zap = get_zap()
    return jsonify({"running": zap.is_running(), "version": zap.get_version() if zap.is_running() else None})


@app.route("/api/tools/zap/spider", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def zap_spider():
    """Start ZAP spider scan."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    params = request.json
    target = params.get("target", "")
    max_children = params.get("max_children", 0)
    recurse = params.get("recurse", True)
    if not target:
        raise ValidationError("Target URL is required")
    result = get_zap().spider_scan(target, max_children, recurse)
    return jsonify(result)


@app.route("/api/tools/zap/spider/status", methods=["GET"])
@require_api_key
@log_request
def zap_spider_status():
    """Get ZAP spider scan status."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    scan_id = request.args.get("scan_id")
    result = get_zap().spider_status(scan_id)
    return jsonify(result)


@app.route("/api/tools/zap/active-scan", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def zap_active_scan():
    """Start ZAP active scan."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    params = request.json
    target = params.get("target", "")
    recurse = params.get("recurse", True)
    scan_policy = params.get("scan_policy")
    if not target:
        raise ValidationError("Target URL is required")
    result = get_zap().active_scan(target, recurse, scan_policy)
    return jsonify(result)


@app.route("/api/tools/zap/active-scan/status", methods=["GET"])
@require_api_key
@log_request
def zap_active_scan_status():
    """Get ZAP active scan status."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    scan_id = request.args.get("scan_id")
    result = get_zap().active_scan_status(scan_id)
    return jsonify(result)


@app.route("/api/tools/zap/alerts", methods=["GET"])
@require_api_key
@log_request
def zap_alerts():
    """Get ZAP scan alerts."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    base_url = request.args.get("base_url")
    start = int(request.args.get("start", 0))
    count = int(request.args.get("count", 100))
    risk_id = request.args.get("risk_id")
    result = get_zap().get_alerts(base_url, start, count, risk_id)
    return jsonify(result)


@app.route("/api/tools/zap/alerts/summary", methods=["GET"])
@require_api_key
@log_request
def zap_alerts_summary():
    """Get ZAP alerts summary."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    base_url = request.args.get("base_url")
    result = get_zap().get_alerts_summary(base_url)
    return jsonify(result)


@app.route("/api/tools/zap/quick-scan", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def zap_quick_scan():
    """Run ZAP quick scan (spider + active scan)."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    params = request.json
    target = params.get("target", "")
    output_file = params.get("output_file")
    if not target:
        raise ValidationError("Target URL is required")
    result = get_zap().quick_scan(target, output_file)
    return jsonify(result)


@app.route("/api/tools/zap/full-scan", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def zap_full_scan():
    """Run ZAP full scan."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    params = request.json
    target = params.get("target", "")
    spider_timeout = params.get("spider_timeout", 300)
    scan_timeout = params.get("scan_timeout", 1800)
    if not target:
        raise ValidationError("Target URL is required")
    result = get_zap().full_scan(target, spider_timeout, scan_timeout)
    return jsonify(result)


@app.route("/api/tools/zap/report", methods=["POST"])
@require_api_key
@log_request
@handle_errors
def zap_report():
    """Generate ZAP scan report."""
    if not ZAP_AVAILABLE:
        return jsonify({"error": "ZAP manager not available"}), 503
    params = request.json
    output_path = params.get("output_path", "/tmp/zap_report.html")
    report_type = params.get("report_type", "html")
    result = get_zap().generate_report(output_path, report_type)
    return jsonify(result)


# ==================== HEALTH CHECK ====================

# Cache for tool availability
_tools_cache = {}
_cache_timestamp = None

@lru_cache(maxsize=1)
def _check_tool_availability_cached():
    """Cached tool availability check"""
    pentesting_tools = ["nmap", "gobuster", "dirb", "nikto", "sqlmap"]
    osint_tools = ["recon-ng", "spiderfoot", "theHarvester", "shodan", "maltego"]
    
    tools_status = {}
    
    for tool in pentesting_tools + osint_tools:
        try:
            result = execute_command(["which", tool], timeout=5)
            tools_status[tool] = result["success"]
        except:
            tools_status[tool] = False
    
    return tools_status


@app.route("/health", methods=["GET"])
def health_check():
    """Health check endpoint with comprehensive tool availability check."""
    global _cache_timestamp
    
    # Clear cache every 5 minutes
    if config.CACHE_HEALTH_CHECK:
        if _cache_timestamp is None or datetime.now() - _cache_timestamp > timedelta(seconds=config.CACHE_TTL_SECONDS):
            _check_tool_availability_cached.cache_clear()
            _cache_timestamp = datetime.now()
        
        tools_status = _check_tool_availability_cached()
    else:
        pentesting_tools = ["nmap", "gobuster", "dirb", "nikto", "sqlmap"]
        osint_tools = ["recon-ng", "spiderfoot", "theHarvester", "shodan", "maltego"]
        tools_status = {}
        
        for tool in pentesting_tools + osint_tools:
            try:
                result = execute_command(["which", tool], timeout=5)
                tools_status[tool] = result["success"]
            except:
                tools_status[tool] = False
    
    pentesting_tools = ["nmap", "gobuster", "dirb", "nikto", "sqlmap"]
    osint_tools = ["recon-ng", "spiderfoot", "theHarvester", "shodan", "maltego"]
    
    pentesting_available = all(tools_status.get(tool, False) for tool in pentesting_tools)
    osint_available = all(tools_status.get(tool, False) for tool in osint_tools)
    
    return jsonify({
        "status": "healthy",
        "message": "Enhanced Kali Linux MCP Server v4 is running",
        "version": "4.0.0",
        "tools_status": tools_status,
        "pentesting_tools_available": pentesting_available,
        "osint_tools_available": osint_available,
        "capabilities": {
            "pentesting": pentesting_available,
            "osint": osint_available,
            "playbooks": PLAYBOOKS_AVAILABLE
        },
        "playbook_count": len(playbook_engine.playbooks) if playbook_engine else 0,
        "configuration": config.to_dict()
    })



@app.route("/health/all", methods=["GET", "OPTIONS"])
def health_check_all():
    """Comprehensive health check for all services."""
    if request.method == "OPTIONS":
        return "", 204
    
    pentesting_tools = ["nmap", "gobuster", "dirb", "nikto", "sqlmap"]
    osint_tools = ["recon-ng", "theHarvester"]
    tools_status = {}
    
    for tool in pentesting_tools + osint_tools:
        try:
            result = subprocess.run(["which", tool], capture_output=True, timeout=5)
            tools_status[tool] = result.returncode == 0
        except:
            tools_status[tool] = False
    
    return jsonify({
        "success": True,
        "status": "healthy",
        "server": "kali-mcp-v4",
        "tools": tools_status,
        "openai_available": OPENAI_CHAT_AVAILABLE,
        "openai_configured": openai_chat_service.is_configured() if openai_chat_service else False,
        "playbooks_available": PLAYBOOKS_AVAILABLE,
        "agentic_sessions_available": AGENTIC_SESSIONS_AVAILABLE if "AGENTIC_SESSIONS_AVAILABLE" in dir() else False
    })

# ==================== PLAYBOOK ENDPOINTS ====================

@app.route("/api/playbooks", methods=["GET"])
@require_api_key
@log_request
def list_playbooks():
    """List all available playbooks."""
    if not PLAYBOOKS_AVAILABLE or not playbook_engine:
        return jsonify({"error": "Playbooks not available"}), 503
    
    try:
        tags = request.args.get("tags")
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 10))
        
        tag_list = tags.split(",") if tags else None
        
        # list_playbooks returns a dict with playbooks and pagination
        result = playbook_engine.list_playbooks(
            tags=tag_list,
            page=page,
            per_page=per_page
        )
        
        return jsonify({
            "success": True,
            "count": result["pagination"]["total"],
            "page": result["pagination"]["page"],
            "per_page": result["pagination"]["per_page"],
            "total_pages": result["pagination"]["total_pages"],
            "playbooks": result["playbooks"]
        })
    except Exception as e:
        logger.error(f"Error listing playbooks: {str(e)}")
        raise ToolExecutionError(str(e))


@app.route("/api/playbooks/<playbook_id>", methods=["GET"])
@require_api_key
@log_request
def get_playbook_details(playbook_id: str):
    """Get detailed information about a specific playbook"""
    if not PLAYBOOKS_AVAILABLE or not playbook_engine:
        return jsonify({"error": "Playbooks not available"}), 503
    
    try:
        playbook = playbook_engine.get_playbook(playbook_id)
        if not playbook:
            return jsonify({"error": f"Playbook not found: {playbook_id}"}), 404
        
        return jsonify({
            "success": True,
            "playbook": playbook
        })
    except Exception as e:
        logger.error(f"Error getting playbook: {str(e)}")
        raise ToolExecutionError(str(e))


@app.route("/api/playbooks/execute", methods=["POST"])
@require_api_key
@log_request
def execute_playbook():
    """Execute a playbook."""
    if not PLAYBOOKS_AVAILABLE or not playbook_engine:
        return jsonify({"error": "Playbooks not available"}), 503
    
    try:
        data = request.json
        playbook_id = data.get("playbook_id")
        target = data.get("target", "")
        params = data.get("params", {})
        workspace = data.get("workspace", "default")
        
        if not playbook_id:
            raise ValidationError("playbook_id is required")
        
        if target:
            target = validate_and_sanitize_target(target)
        
        if workspace and not validate_workspace_name(workspace):
            raise ValidationError(f"Invalid workspace name: {workspace}")
        
        logger.info(f"Executing playbook: {playbook_id} on target: {target}")
        
        result = playbook_engine.execute_playbook(
            playbook_id=playbook_id,
            target=target,
            params=params,
            workspace=workspace
        )
        
        return jsonify(result)
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Error executing playbook: {str(e)}")
        logger.error(traceback.format_exc())
        raise ToolExecutionError(str(e))


@app.route("/api/playbooks/tags", methods=["GET"])
@require_api_key
@log_request
def list_playbook_tags():
    """List all unique tags across all playbooks"""
    if not PLAYBOOKS_AVAILABLE or not playbook_engine:
        return jsonify({"error": "Playbooks not available"}), 503
    
    try:
        all_tags = set()
        for playbook in playbook_engine.playbooks.values():
            all_tags.update(playbook.get('tags', []))
        
        return jsonify({
            "success": True,
            "tags": sorted(list(all_tags))
        })
    except Exception as e:
        logger.error(f"Error listing tags: {str(e)}")
        raise ToolExecutionError(str(e))




# ==================== ASYNC JOB ENDPOINTS ====================

@app.route('/api/jobs/start', methods=['POST'])
@require_api_key
@log_request
def start_async_job():
    """Start an async job and return job_id immediately."""
    if not ASYNC_JOBS_AVAILABLE:
        return jsonify({'error': 'Async jobs not available'}), 503
    try:
        data = request.json
        command = data.get('command', '')
        stall_timeout = data.get('stall_timeout', 120)
        max_timeout = data.get('max_timeout', 3600)
        if not command:
            raise ValidationError('command is required')
        import shlex
        cmd_list = shlex.split(command)
        job_id = job_manager.start_job(cmd_list, stall_timeout, max_timeout)
        return jsonify({'success': True, 'job_id': job_id, 'message': 'Job started. Poll /api/jobs/<job_id>/status for progress.'})
    except Exception as e:
        raise ToolExecutionError(str(e))

@app.route('/api/jobs/<job_id>/status', methods=['GET'])
@require_api_key
@log_request
def get_job_status(job_id):
    """Get job status and metadata."""
    if not ASYNC_JOBS_AVAILABLE:
        return jsonify({'error': 'Async jobs not available'}), 503
    status = job_manager.get_status(job_id)
    if not status:
        return jsonify({'error': f'Job not found: {job_id}'}), 404
    return jsonify({'success': True, **status})

@app.route('/api/jobs/<job_id>/output', methods=['GET'])
@require_api_key
@log_request
def get_job_output(job_id):
    """Get job output. Use tail param to limit output size."""
    if not ASYNC_JOBS_AVAILABLE:
        return jsonify({'error': 'Async jobs not available'}), 503
    tail = int(request.args.get('tail', 0))
    output = job_manager.get_output(job_id, tail)
    if not output:
        return jsonify({'error': f'Job not found: {job_id}'}), 404
    return jsonify({'success': True, **output})

@app.route('/api/jobs/<job_id>/cancel', methods=['POST'])
@require_api_key
@log_request
def cancel_job(job_id):
    """Cancel a running job."""
    if not ASYNC_JOBS_AVAILABLE:
        return jsonify({'error': 'Async jobs not available'}), 503
    if job_manager.cancel_job(job_id):
        return jsonify({'success': True, 'message': f'Job {job_id} cancelled'})
    return jsonify({'error': f'Cannot cancel job {job_id} (not running or not found)'}), 400

@app.route('/api/jobs', methods=['GET'])
@require_api_key
@log_request
def list_async_jobs():
    """List all jobs, optionally filter by status."""
    if not ASYNC_JOBS_AVAILABLE:
        return jsonify({'error': 'Async jobs not available'}), 503
    status = request.args.get('status')
    jobs = job_manager.list_jobs(status)
    return jsonify({'success': True, 'jobs': jobs, 'count': len(jobs)})



# ==================== FRONTEND CONFIG ENDPOINT ====================

@app.route('/api/config', methods=['GET'])
@log_request
def get_frontend_config():
    """
    Get server configuration for frontend integration.
    Returns all settings needed to populate the frontend UI.
    """
    # Get available tools
    pentesting_tools = ['nmap', 'gobuster', 'dirb', 'nikto', 'sqlmap']
    osint_tools = ['recon-ng', 'spiderfoot', 'theHarvester', 'shodan', 'maltego']
    
    tools_status = {}
    for tool in pentesting_tools + osint_tools:
        try:
            result = execute_command(['which', tool], timeout=5)
            tools_status[tool] = result['success']
        except:
            tools_status[tool] = False
    
    enabled_tools = [tool for tool, available in tools_status.items() if available]
    
    # Get playbook info
    playbook_info = []
    if playbook_engine:
        for pb_id, pb in playbook_engine.playbooks.items():
            playbook_info.append({
                'id': pb.get('id'),
                'name': pb.get('name'),
                'description': pb.get('description', '')[:200],
                'tags': pb.get('tags', []),
                'risk_level': pb.get('risk_level', 'medium'),
                'estimated_duration': pb.get('estimated_duration', 'unknown')
            })
    
    return jsonify({
        'success': True,
        'server': {
            'name': 'Kali MCP Server',
            'version': '4.0.0',
            'status': 'healthy',
            'endpoint': f'http://localhost:{config.API_PORT}',
            'port': config.API_PORT
        },
        'kaliMCPServer': {
            'enabled': True,
            'serverEndpoint': f'http://localhost:{config.API_PORT}',
            'port': config.API_PORT,
            'timeout': config.COMMAND_TIMEOUT * 1000,  # Convert to ms for frontend
            'maxRetries': 3,
            'enabledTools': enabled_tools,
            'allTools': pentesting_tools + osint_tools,
            'toolsStatus': tools_status,
            'resourceLimits': {
                'maxConcurrentJobs': config.MAX_WORKERS,
                'maxMemoryUsage': '4GB',
                'maxExecutionTime': config.COMMAND_TIMEOUT
            },
            'securitySettings': {
                'sandboxMode': False,
                'allowNetworkAccess': True,
                'allowSystemCommands': True,
                'requireAuth': config.REQUIRE_AUTH,
                'rateLimitEnabled': config.RATE_LIMIT_ENABLED,
                'blockedCommands': ['rm -rf /', 'dd if=/dev/zero', 'mkfs', ':(){ :|:& };:']
            }
        },
        'capabilities': {
            'pentesting': True,
            'osint': True,
            'playbooks': PLAYBOOKS_AVAILABLE,
            'asyncJobs': ASYNC_JOBS_AVAILABLE if 'ASYNC_JOBS_AVAILABLE' in dir() else True
        },
        'playbooks': {
            'count': len(playbook_info),
            'available': playbook_info
        },
        'endpoints': {
            'health': '/health',
            'config': '/api/config',
            'tools': {
                'nmap': '/api/tools/nmap',
                'gobuster': '/api/tools/gobuster',
                'nikto': '/api/tools/nikto',
                'sqlmap': '/api/tools/sqlmap',
                'dirb': '/api/tools/dirb'
            },
            'osint': {
                'reconng': '/api/osint/recon-ng/execute',
                'theharvester': '/api/osint/theharvester'
            },
            'playbooks': {
                'list': '/api/playbooks',
                'execute': '/api/playbooks/execute',
                'details': '/api/playbooks/<id>'
            },
            'jobs': {
                'start': '/api/jobs/start',
                'status': '/api/jobs/<id>/status',
                'output': '/api/jobs/<id>/output',
                'cancel': '/api/jobs/<id>/cancel',
                'list': '/api/jobs'
            },
            'command': '/api/command'
        }
    })



# ==================== OPENAI CHAT ENDPOINTS ====================

@app.route('/api/chat/config', methods=['GET'])
@log_request
def get_chat_config():
    """Get chat configuration status."""
    return jsonify({
        'success': True,
        'available': OPENAI_CHAT_AVAILABLE,
        'configured': openai_chat_service.is_configured() if openai_chat_service else False,
        'models': ['gpt-4o-mini', 'gpt-4o', 'gpt-4-turbo', 'gpt-3.5-turbo'],
        'default_model': 'gpt-4o-mini'
    })


@app.route('/api/chat/message', methods=['POST'])
@require_api_key
@log_request
def chat_message():
    """
    Send a chat message and get a response (non-streaming).
    
    Request body:
    {
        "messages": [{"role": "user", "content": "..."}],
        "model": "gpt-4o-mini",
        "temperature": 0.7,
        "max_tokens": 2000,
        "use_security_context": true
    }
    """
    if not OPENAI_CHAT_AVAILABLE or not openai_chat_service:
        return jsonify({'error': 'OpenAI chat not available'}), 503
    
    if not openai_chat_service.is_configured():
        return jsonify({'error': 'OpenAI API key not configured. Set OPENAI_API_KEY environment variable.'}), 503
    
    try:
        data = request.json
        messages = data.get('messages', [])
        model = data.get('model', 'gpt-4o-mini')
        temperature = data.get('temperature', 0.7)
        max_tokens = data.get('max_tokens', 2000)
        use_security_context = data.get('use_security_context', True)
        
        print(f"[CHAT] Received {len(messages)} messages for {provider}")
        print(f"[CHAT] Messages: {messages}")
    
        if not messages:
            raise ValidationError('messages is required')
        
        # Use IppsY system prompt for security context
        system_prompt = IPPSY_SYSTEM_PROMPT if use_security_context else None
        
        # Run async function synchronously
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            result = loop.run_until_complete(
                openai_chat_service.chat_completion(
                    messages=messages,
                    model=model,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    system_prompt=system_prompt
                )
            )
        finally:
            loop.close()
        
        if 'error' in result:
            return jsonify({'success': False, 'error': result['error']}), 500
        
        return jsonify({
            'success': True,
            'content': result['content'],
            'model': result.get('model'),
            'usage': result.get('usage')
        })
        
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Chat error: {str(e)}")
        raise ToolExecutionError(str(e))


@app.route('/api/chat/stream', methods=['POST'])
@require_api_key
@log_request
def chat_stream():
    """
    Stream a chat response using Server-Sent Events (SSE).
    
    Request body: Same as /api/chat/message
    
    Response: SSE stream with chunks
    """
    if not OPENAI_CHAT_AVAILABLE or not openai_chat_service:
        return jsonify({'error': 'OpenAI chat not available'}), 503
    
    if not openai_chat_service.is_configured():
        return jsonify({'error': 'OpenAI API key not configured'}), 503
    
    try:
        data = request.json
        messages = data.get('messages', [])
        model = data.get('model', 'gpt-4o-mini')
        temperature = data.get('temperature', 0.7)
        max_tokens = data.get('max_tokens', 2000)
        use_security_context = data.get('use_security_context', True)
        
        print(f"[CHAT] Received {len(messages)} messages for {provider}")
        print(f"[CHAT] Messages: {messages}")
    
        if not messages:
            raise ValidationError('messages is required')
        
        system_prompt = IPPSY_SYSTEM_PROMPT if use_security_context else None
        
        def generate():
            import asyncio
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            
            async def stream():
                async for chunk in openai_chat_service.stream_chat_completion(
                    messages=messages,
                    model=model,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    system_prompt=system_prompt
                ):
                    yield chunk
            
            try:
                # Create async generator
                gen = stream()
                while True:
                    try:
                        chunk = loop.run_until_complete(gen.__anext__())
                        yield f"data: {json.dumps(chunk)}\n\n"
                    except StopAsyncIteration:
                        break
            finally:
                loop.close()
            
            yield "data: [DONE]\n\n"
        
        from flask import Response
        return Response(
            generate(),
            mimetype='text/event-stream',
            headers={
                'Cache-Control': 'no-cache',
                'Connection': 'keep-alive',
                'X-Accel-Buffering': 'no'
            }
        )
        
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Stream error: {str(e)}")
        raise ToolExecutionError(str(e))

# ==================== MAIN ====================

# ==================== AGENTIC SESSION ENDPOINTS ====================

@app.route('/api/agentic/session', methods=['POST'])
@log_request
def create_agentic_session():
    """Create a new agentic penetration testing session."""
    if not AGENTIC_SESSIONS_AVAILABLE:
        return jsonify({'error': 'Agentic sessions not available'}), 503
    try:
        data = request.json
        target = data.get('target')
        if not target:
            raise ValidationError('target is required')
        session = session_manager.create_session(target=target, config=data.get('config', {}), playbook_id=data.get('playbook_id'))
        return jsonify({'success': True, 'session_id': session.session_id, 'websocket_url': f'/ws/session/{session.session_id}'})
    except ValidationError:
        raise
    except Exception as e:
        logger.error(f"Failed to create session: {e}")
        raise ToolExecutionError(str(e))

@app.route('/api/agentic/session/<session_id>', methods=['GET'])
@log_request
def get_agentic_session(session_id):
    """Get session state."""
    if not AGENTIC_SESSIONS_AVAILABLE:
        return jsonify({'error': 'Agentic sessions not available'}), 503
    session = session_manager.get_session(session_id)
    if not session:
        return jsonify({'error': 'Session not found'}), 404
    return jsonify({'success': True, 'session': session.get_state()})

@app.route('/api/agentic/session/<session_id>/approve', methods=['POST'])
@log_request
def approve_action(session_id):
    """Approve or reject a pending action."""
    if not AGENTIC_SESSIONS_AVAILABLE:
        return jsonify({'error': 'Agentic sessions not available'}), 503
    session = session_manager.get_session(session_id)
    if not session:
        return jsonify({'error': 'Session not found'}), 404
    try:
        data = request.json
        session.handle_approval_response(data.get('approval_id'), data.get('approved', False), data.get('modified_command'), data.get('reason'))
        return jsonify({'success': True})
    except Exception as e:
        raise ToolExecutionError(str(e))

@app.route('/api/agentic/session/<session_id>/input', methods=['POST'])
@log_request
def send_human_input(session_id):
    """Send human input to the session."""
    if not AGENTIC_SESSIONS_AVAILABLE:
        return jsonify({'error': 'Agentic sessions not available'}), 503
    session = session_manager.get_session(session_id)
    if not session:
        return jsonify({'error': 'Session not found'}), 404
    session.handle_human_input(request.json.get('content', ''))
    return jsonify({'success': True})

@app.route('/api/agentic/session/<session_id>/control', methods=['POST'])
@log_request
def control_session(session_id):
    """Control session (pause/resume/stop)."""
    if not AGENTIC_SESSIONS_AVAILABLE:
        return jsonify({'error': 'Agentic sessions not available'}), 503
    session = session_manager.get_session(session_id)
    if not session:
        return jsonify({'error': 'Session not found'}), 404
    action = request.json.get('action')
    if action == 'pause': session.pause()
    elif action == 'resume': session.resume()
    elif action == 'stop': session.stop()
    return jsonify({'success': True, 'status': session.status.value})

@app.route('/api/agentic/sessions', methods=['GET'])
@log_request
def list_agentic_sessions():
    """List all agentic sessions."""
    if not AGENTIC_SESSIONS_AVAILABLE:
        return jsonify({'error': 'Agentic sessions not available'}), 503
    return jsonify({'success': True, 'sessions': session_manager.list_sessions()})

@sock.route('/ws/session/<session_id>')
def session_websocket(ws, session_id):
    """WebSocket endpoint for real-time session communication."""
    if not AGENTIC_SESSIONS_AVAILABLE:
        ws.send(json.dumps({'error': 'Agentic sessions not available'}))
        return
    session = session_manager.get_session(session_id)
    if not session:
        ws.send(json.dumps({'error': 'Session not found'}))
        return
    logger.info(f"WebSocket connected to session {session_id}")
    ws.send(json.dumps({'type': 'session_state', 'session': session.get_state()}))
    stop_sender = threading.Event()
    def send_events():
        while not stop_sender.is_set():
            try:
                event = session.message_queue.get(timeout=0.1)
                ws.send(json.dumps(event))
            except:
                continue
    sender_thread = threading.Thread(target=send_events, daemon=True)
    sender_thread.start()
    try:
        while True:
            message = ws.receive()
            if message is None:
                break
            try:
                data = json.loads(message)
                msg_type = data.get('type')
                if msg_type == 'approval_response':
                    session.handle_approval_response(data.get('approval_id'), data.get('approved', False), data.get('modified_command'), data.get('reason'))
                elif msg_type == 'human_input':
                    session.handle_human_input(data.get('content', ''))
                elif msg_type == 'pause': session.pause()
                elif msg_type == 'resume': session.resume()
                elif msg_type == 'stop':
                    session.stop()
                    break
            except Exception as e:
                ws.send(json.dumps({'type': 'error', 'content': str(e)}))
    finally:
        stop_sender.set()
        sender_thread.join(timeout=1)
        logger.info(f"WebSocket disconnected from session {session_id}")




# ========================================
# Unified Chat API (OpenAI + Anthropic)
# ========================================

@app.route('/api/chat/unified', methods=['POST'])
@handle_errors
def unified_chat():
    import aiohttp
    import asyncio
    data = request.get_json() or {}
    messages = data.get('messages', [])
    provider = data.get('provider', 'openai')
    model = data.get('model', 'gpt-4o-mini' if provider == 'openai' else 'claude-sonnet-4-20250514')
    temperature = data.get('temperature', 0.3)
    max_tokens = data.get('max_tokens', 4096)
    print(f"[CHAT] Received {len(messages)} messages for {provider}")
    print(f"[CHAT] Messages: {messages}")
    
    if not messages:
        raise ValidationError('messages is required')
    openai_key = os.environ.get('OPENAI_API_KEY', '')
    anthropic_key = os.environ.get('ANTHROPIC_API_KEY', '')
    system_prompt = 'You are an expert AI cybersecurity agent specializing in penetration testing.'
    async def call_openai():
        if not openai_key:
            return {'success': False, 'error': 'OpenAI API key not configured'}
        all_messages = [{'role': 'system', 'content': system_prompt}]
        all_messages.extend(messages)
        async with aiohttp.ClientSession() as session:
            async with session.post('https://api.openai.com/v1/chat/completions', headers={'Content-Type': 'application/json', 'Authorization': f'Bearer {openai_key}'}, json={'model': model, 'messages': all_messages, 'temperature': temperature, 'max_tokens': max_tokens}) as resp:
                if resp.status != 200:
                    error_data = await resp.json()
                    return {'success': False, 'error': error_data.get('error', {}).get('message', f'HTTP {resp.status}')}
                data = await resp.json()
                return {'success': True, 'content': data['choices'][0]['message']['content'], 'provider': 'openai', 'model': model}
    async def call_anthropic():
        if not anthropic_key:
            return {'success': False, 'error': 'Anthropic API key not configured'}
        anthropic_messages = [{'role': msg['role'], 'content': msg['content']} for msg in messages if msg['role'] in ['user', 'assistant']]
        async with aiohttp.ClientSession() as session:
            async with session.post('https://api.anthropic.com/v1/messages', headers={'Content-Type': 'application/json', 'x-api-key': anthropic_key, 'anthropic-version': '2023-06-01'}, json={'model': model, 'system': system_prompt, 'messages': anthropic_messages, 'temperature': temperature, 'max_tokens': max_tokens}) as resp:
                if resp.status != 200:
                    error_data = await resp.json()
                    return {'success': False, 'error': error_data.get('error', {}).get('message', f'HTTP {resp.status}')}
                data = await resp.json()
                return {'success': True, 'content': data['content'][0]['text'], 'provider': 'anthropic', 'model': model}
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        result = loop.run_until_complete(call_anthropic() if provider == 'anthropic' else call_openai())
    finally:
        loop.close()
    return jsonify(result) if result.get('success') else (jsonify(result), 500)



@app.route('/api/chat/unified/stream', methods=['POST'])
def unified_chat_stream():
    """Streaming chat endpoint using Server-Sent Events (SSE)"""
    import requests
    
    data = request.get_json() or {}
    messages = data.get('messages', [])
    provider = data.get('provider', 'openai')
    model = data.get('model', 'gpt-4o-mini' if provider == 'openai' else 'claude-sonnet-4-20250514')
    temperature = data.get('temperature', 0.3)
    max_tokens = data.get('max_tokens', 4096)
    
    print(f"[CHAT] Received {len(messages)} messages for {provider}")
    print(f"[CHAT] Messages: {messages}")
    
    if not messages:
        return jsonify({'success': False, 'error': 'messages is required'}), 400
    
    openai_key = os.environ.get('OPENAI_API_KEY', '')
    anthropic_key = os.environ.get('ANTHROPIC_API_KEY', '')
    system_prompt = data.get('system_prompt', 'You are an expert AI cybersecurity agent specializing in penetration testing.')
    
    def generate_openai():
        if not openai_key:
            yield f"data: {json.dumps({'error': 'OpenAI API key not configured'})}\n\n"
            return
        all_messages = [{'role': 'system', 'content': system_prompt}]
        all_messages.extend(messages)
        try:
            resp = requests.post(
                'https://api.openai.com/v1/chat/completions',
                headers={'Content-Type': 'application/json', 'Authorization': f'Bearer {openai_key}'},
                json={'model': model, 'messages': all_messages, 'temperature': temperature, 'max_tokens': max_tokens, 'stream': True},
                stream=True
            )
            if resp.status_code != 200:
                yield f"data: {json.dumps({'error': f'HTTP {resp.status_code}'})}\n\n"
                return
            for line in resp.iter_lines():
                if line:
                    line_text = line.decode('utf-8')
                    if line_text.startswith('data: '):
                        data_str = line_text[6:]
                        if data_str == '[DONE]':
                            yield f"data: {json.dumps({'done': True})}\n\n"
                            break
                        try:
                            chunk = json.loads(data_str)
                            content = chunk.get('choices', [{}])[0].get('delta', {}).get('content', '')
                            if content:
                                yield f"data: {json.dumps({'content': content})}\n\n"
                        except:
                            continue
        except Exception as e:
            yield f"data: {json.dumps({'error': str(e)})}\n\n"
    
    def generate_anthropic():
        if not anthropic_key:
            yield f"data: {json.dumps({'error': 'Anthropic API key not configured'})}\n\n"
            return
        anthropic_messages = [{'role': m['role'], 'content': m['content']} for m in messages if m['role'] in ['user', 'assistant']]
        try:
            resp = requests.post(
                'https://api.anthropic.com/v1/messages',
                headers={'Content-Type': 'application/json', 'x-api-key': anthropic_key, 'anthropic-version': '2023-06-01'},
                json={'model': model, 'system': system_prompt, 'messages': anthropic_messages, 'temperature': temperature, 'max_tokens': max_tokens, 'stream': True},
                stream=True
            )
            if resp.status_code != 200:
                yield f"data: {json.dumps({'error': f'HTTP {resp.status_code}'})}\n\n"
                return
            for line in resp.iter_lines():
                if line:
                    line_text = line.decode('utf-8')
                    if line_text.startswith('data: '):
                        try:
                            event = json.loads(line_text[6:])
                            if event.get('type') == 'content_block_delta':
                                content = event.get('delta', {}).get('text', '')
                                if content:
                                    yield f"data: {json.dumps({'content': content})}\n\n"
                            elif event.get('type') == 'message_stop':
                                yield f"data: {json.dumps({'done': True})}\n\n"
                                break
                        except:
                            continue
        except Exception as e:
            yield f"data: {json.dumps({'error': str(e)})}\n\n"
    
    gen = generate_anthropic if provider == 'anthropic' else generate_openai
    return Response(stream_with_context(gen()), mimetype='text/event-stream', headers={'Cache-Control': 'no-cache', 'Connection': 'keep-alive', 'X-Accel-Buffering': 'no'})


@app.route('/api/chat/unified/config', methods=['GET'])
def unified_chat_config():
    openai_key = os.environ.get('OPENAI_API_KEY', '')
    anthropic_key = os.environ.get('ANTHROPIC_API_KEY', '')
    return jsonify({'openai_configured': bool(openai_key), 'anthropic_configured': bool(anthropic_key), 'available_providers': [p for p, k in [('openai', openai_key), ('anthropic', anthropic_key)] if k]})

def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Run the Enhanced Kali Linux MCP Server v4"
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable debug mode"
    )
    parser.add_argument(
        "--port",
        type=int,
        default=config.API_PORT,
        help=f"Port for the API server (default: {config.API_PORT})"
    )
    parser.add_argument(
        "--host",
        type=str,
        default=config.HOST,
        help=f"Host to bind to (default: {config.HOST})"
    )
    parser.add_argument(
        "--require-auth",
        action="store_true",
        help="Require API key authentication"
    )
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    
    # Update config based on args
    if args.debug:
        os.environ["DEBUG_MODE"] = "1"
        os.environ["LOG_LEVEL"] = "DEBUG"
        logger.setLevel(logging.DEBUG)
        logger.debug("Debug mode enabled")
    
    if args.require_auth:
        os.environ["REQUIRE_AUTH"] = "true"
        config.REQUIRE_AUTH = True
    
    # Update port and host
    port = args.port
    host = args.host
    
    # Initialize playbook engine
    if PLAYBOOKS_AVAILABLE:
        try:
            playbook_engine = PlaybookEngine(f"http://localhost:{port}", config.COMMAND_TIMEOUT)
            # Set up tool executor for playbook engine
            playbook_engine.set_tool_executor(playbook_tool_executor)
            logger.info(f"Loaded {len(playbook_engine.playbooks)} playbooks")
        except Exception as e:
            logger.warning(f"Failed to initialize playbook engine: {e}")
    
    # Log startup info
    logger.info("=" * 60)
    logger.info(f"Starting Enhanced Kali Linux MCP Server v4")
    logger.info(f"Host: {host}")
    logger.info(f"Port: {port}")
    logger.info(f"Debug: {args.debug}")
    logger.info(f"Auth Required: {config.REQUIRE_AUTH}")
    logger.info(f"Rate Limiting: {config.RATE_LIMIT_ENABLED}")
    logger.info("Available capabilities: Pentesting + OSINT + Playbooks")
    logger.info("=" * 60)
    
    # Start the server
    app.run(host=host, port=port, debug=args.debug)
