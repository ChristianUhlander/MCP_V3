#!/usr/bin/env python3
"""
Agent Executor for AI-Guided Penetration Testing

This module provides the AI agent loop that:
1. Loads playbook(s) and transforms them into Claude system prompt
2. Calls Claude API with tool definitions
3. Parses tool_use responses
4. Routes through HITL approval based on risk
5. Executes approved commands
6. Feeds tool_result back to context
7. Loops until complete

Designed for less experienced operators to conduct advanced pentests
with AI guidance and human oversight.
"""

import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, Any, List, Optional, Callable
import requests

logger = logging.getLogger(__name__)


# =============================================================================
# TOOL DEFINITIONS (Anthropic Format)
# =============================================================================

TOOL_DEFINITIONS = [
    {
        "name": "nmap_scan",
        "description": """Execute Nmap port scanner against a target.
        
Use this tool to:
- Discover open ports on a target
- Identify running services and versions
- Run NSE scripts for vulnerability detection
- Perform OS fingerprinting

Common scan types:
- "-sV" = Version detection (default)
- "-sS" = SYN stealth scan (requires root)
- "-sC" = Default scripts
- "-sV -sC" = Version + scripts
- "-A" = Aggressive (OS, version, scripts, traceroute)
- "--script=vuln" = Vulnerability scripts""",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target IP, hostname, or CIDR range"
                },
                "scan_type": {
                    "type": "string",
                    "description": "Nmap scan flags (e.g., '-sV', '-sS', '-A')",
                    "default": "-sV"
                },
                "ports": {
                    "type": "string",
                    "description": "Port specification (e.g., '22,80,443', '1-1000', '-' for all)",
                    "default": ""
                },
                "additional_args": {
                    "type": "string",
                    "description": "Additional nmap arguments",
                    "default": ""
                }
            },
            "required": ["target"]
        }
    },
    {
        "name": "gobuster_scan",
        "description": """Execute Gobuster for directory/DNS/vhost enumeration.
        
Use this tool to:
- Find hidden directories and files on web servers
- Enumerate DNS subdomains
- Discover virtual hosts

Modes:
- "dir" = Directory/file enumeration (most common)
- "dns" = DNS subdomain enumeration
- "vhost" = Virtual host enumeration
- "fuzz" = Fuzzing mode""",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target URL (for dir mode) or domain (for dns mode)"
                },
                "mode": {
                    "type": "string",
                    "enum": ["dir", "dns", "vhost", "fuzz"],
                    "description": "Gobuster mode",
                    "default": "dir"
                },
                "wordlist": {
                    "type": "string",
                    "description": "Path to wordlist",
                    "default": "/usr/share/wordlists/dirb/common.txt"
                },
                "additional_args": {
                    "type": "string",
                    "description": "Additional gobuster arguments",
                    "default": ""
                }
            },
            "required": ["url"]
        }
    },
    {
        "name": "nikto_scan",
        "description": """Execute Nikto web server vulnerability scanner.
        
Use this tool to:
- Scan web servers for known vulnerabilities
- Detect dangerous files/programs
- Check for outdated server software
- Find common misconfigurations

This is a noisy scanner - it will be logged by the target.""",
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target URL (e.g., 'http://192.168.1.100')"
                },
                "additional_args": {
                    "type": "string",
                    "description": "Additional nikto arguments",
                    "default": ""
                }
            },
            "required": ["target"]
        }
    },
    {
        "name": "sqlmap_scan",
        "description": """Execute SQLmap SQL injection scanner.
        
Use this tool to:
- Test for SQL injection vulnerabilities
- Extract database information
- Dump database contents (with approval)

WARNING: This is an active exploitation tool. Use with caution.
Always get explicit approval before running against production systems.""",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target URL with parameter (e.g., 'http://target.com/page?id=1')"
                },
                "data": {
                    "type": "string",
                    "description": "POST data string for POST-based injection",
                    "default": ""
                },
                "additional_args": {
                    "type": "string",
                    "description": "Additional sqlmap arguments (e.g., '--dbs', '--tables')",
                    "default": "--batch"
                }
            },
            "required": ["url"]
        }
    },
    {
        "name": "dirb_scan",
        "description": """Execute DIRB web content scanner.
        
Use this tool to:
- Find hidden directories and files
- Brute-force web paths
- Alternative to Gobuster with different detection methods""",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Target URL"
                },
                "wordlist": {
                    "type": "string",
                    "description": "Path to wordlist",
                    "default": "/usr/share/wordlists/dirb/common.txt"
                },
                "additional_args": {
                    "type": "string",
                    "description": "Additional dirb arguments",
                    "default": ""
                }
            },
            "required": ["url"]
        }
    },
    {
        "name": "theharvester_scan",
        "description": """Execute theHarvester for OSINT gathering.
        
Use this tool to:
- Find email addresses associated with a domain
- Discover subdomains
- Gather information from public sources (Google, Bing, LinkedIn, etc.)

This is a passive reconnaissance tool - minimal footprint on target.""",
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Target domain"
                },
                "sources": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Data sources to use",
                    "default": ["all"]
                },
                "limit": {
                    "type": "integer",
                    "description": "Limit results",
                    "default": 500
                }
            },
            "required": ["domain"]
        }
    },
    {
        "name": "execute_command",
        "description": """Execute an arbitrary shell command on the Kali system.
        
Use this for commands not covered by other tools, such as:
- whatweb for technology fingerprinting
- curl for manual HTTP requests
- enum4linux for SMB enumeration
- Custom scripts

Be specific about what command you're running and why.""",
        "input_schema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Shell command to execute"
                },
                "timeout": {
                    "type": "integer",
                    "description": "Command timeout in seconds",
                    "default": 300
                }
            },
            "required": ["command"]
        }
    }
]


# =============================================================================
# RISK ASSESSMENT
# =============================================================================

class RiskLevel(Enum):
    SAFE = "safe"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def assess_risk(tool_name: str, tool_input: Dict[str, Any]) -> RiskLevel:
    """
    Assess the risk level of a tool call.
    
    Returns:
        RiskLevel indicating how risky this action is
    """
    # Critical risk - active exploitation
    if tool_name == "sqlmap_scan":
        args = tool_input.get("additional_args", "")
        if any(x in args for x in ["--dump", "--os-shell", "--sql-shell", "--file-read"]):
            return RiskLevel.CRITICAL
        return RiskLevel.HIGH
    
    if tool_name == "execute_command":
        cmd = tool_input.get("command", "").lower()
        # Critical commands
        if any(x in cmd for x in ["rm -rf", "mkfs", "dd if=", "> /dev/", "chmod 777"]):
            return RiskLevel.CRITICAL
        # High risk commands
        if any(x in cmd for x in ["hydra", "john", "hashcat", "msfconsole", "exploit"]):
            return RiskLevel.HIGH
        # Medium risk
        if any(x in cmd for x in ["wget", "curl -o", "nc -e", "bash -i"]):
            return RiskLevel.MEDIUM
        return RiskLevel.LOW
    
    # High risk - aggressive scanning
    if tool_name == "nmap_scan":
        scan_type = tool_input.get("scan_type", "")
        if any(x in scan_type for x in ["--script=exploit", "-sU", "-A"]):
            return RiskLevel.MEDIUM
        if "--script=vuln" in scan_type:
            return RiskLevel.MEDIUM
        return RiskLevel.LOW
    
    # Medium risk - active enumeration
    if tool_name in ["nikto_scan", "gobuster_scan", "dirb_scan"]:
        return RiskLevel.MEDIUM
    
    # Low risk - passive/info gathering
    if tool_name == "theharvester_scan":
        return RiskLevel.SAFE
    
    return RiskLevel.LOW


# =============================================================================
# PLAYBOOK TO PROMPT TRANSFORMER
# =============================================================================

def transform_playbooks_to_prompt(
    playbooks: List[Dict[str, Any]],
    target: str,
    metadata: Dict[str, Any] = None
) -> str:
    """
    Transform one or more playbooks into a comprehensive system prompt.
    
    Args:
        playbooks: List of playbook dictionaries
        target: Target IP/domain/URL
        metadata: Additional context (scope, rules of engagement, etc.)
    
    Returns:
        System prompt string for Claude
    """
    metadata = metadata or {}
    
    prompt_parts = [
        "# AI Penetration Testing Agent",
        "",
        "You are an expert penetration testing AI agent conducting an **authorized security assessment**.",
        "Your role is to guide the operator through a comprehensive security test, explaining each step",
        "and adapting your approach based on findings.",
        "",
        "## Target Information",
        f"- **Primary Target**: {target}",
    ]
    
    # Add metadata
    if metadata.get("scope"):
        prompt_parts.append(f"- **Scope**: {metadata['scope']}")
    if metadata.get("rules_of_engagement"):
        prompt_parts.append(f"- **Rules of Engagement**: {metadata['rules_of_engagement']}")
    if metadata.get("excluded_targets"):
        prompt_parts.append(f"- **Excluded Targets**: {', '.join(metadata['excluded_targets'])}")
    if metadata.get("time_window"):
        prompt_parts.append(f"- **Testing Window**: {metadata['time_window']}")
    
    prompt_parts.extend([
        "",
        "## Your Approach",
        "",
        "1. **EXPLAIN** your reasoning before each action",
        "2. **FOLLOW** the playbook stages as guidance, but adapt based on findings",
        "3. **REPORT** findings immediately with severity assessment",
        "4. **PAUSE** for critical findings that need human review",
        "5. **SKIP** irrelevant steps (e.g., SMB enum if port 445 closed)",
        "6. **ADD** additional tests when you discover something interesting",
        "",
    ])
    
    # Add playbook guidance
    prompt_parts.append("## Playbook Guidance")
    prompt_parts.append("")
    
    for i, playbook in enumerate(playbooks, 1):
        pb_name = playbook.get("name", f"Playbook {i}")
        pb_desc = playbook.get("description", "").strip()
        
        prompt_parts.append(f"### {pb_name}")
        if pb_desc:
            # Truncate long descriptions
            if len(pb_desc) > 300:
                pb_desc = pb_desc[:300] + "..."
            prompt_parts.append(f"*{pb_desc}*")
        prompt_parts.append("")
        
        stages = playbook.get("stages", [])
        for stage in stages:
            stage_name = stage.get("name", "Unnamed Stage")
            stage_condition = stage.get("condition")
            
            if stage_condition:
                prompt_parts.append(f"**{stage_name}** *(Condition: {stage_condition})*")
            else:
                prompt_parts.append(f"**{stage_name}**")
            
            steps = stage.get("steps", [])
            for step in steps:
                step_name = step.get("name", "Unnamed Step")
                tool = step.get("tool", "unknown")
                step_condition = step.get("condition")
                
                step_line = f"  - {step_name} (`{tool}`)"
                if step_condition:
                    step_line += f" *[if {step_condition}]*"
                prompt_parts.append(step_line)
            
            prompt_parts.append("")
    
    # Add guidelines
    prompt_parts.extend([
        "## Guidelines",
        "",
        "### Severity Levels",
        "- 🔴 **CRITICAL**: Immediate exploitation possible (SQLi, RCE, auth bypass)",
        "- 🟠 **HIGH**: Significant vulnerability (sensitive data exposure, privilege escalation path)",
        "- 🟡 **MEDIUM**: Notable issue (information disclosure, misconfigurations)",
        "- 🟢 **LOW**: Minor issue (verbose errors, outdated software)",
        "- ⚪ **INFO**: Informational finding (open ports, service versions)",
        "",
        "### When to Pause for Human Review",
        "- Critical vulnerabilities found",
        "- Unexpected system access gained",
        "- Sensitive data discovered",
        "- Unsure about scope or authorization",
        "",
        "### Output Format",
        "When reporting findings, use this format:",
        "```",
        "🔴 CRITICAL: [Title]",
        "   Location: [URL/IP/Port]",
        "   Evidence: [Proof of vulnerability]",
        "   Impact: [What an attacker could do]",
        "   Recommendation: [How to fix]",
        "```",
        "",
        "Now, begin the assessment. Start with reconnaissance and work through the playbook stages.",
        "Explain what you're doing and why at each step."
    ])
    
    return "\n".join(prompt_parts)


# =============================================================================
# AGENT EXECUTOR
# =============================================================================

@dataclass
class AgentState:
    """Tracks the state of an agent execution"""
    messages: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    discovered_ports: List[str] = field(default_factory=list)
    discovered_services: Dict[str, str] = field(default_factory=dict)
    current_phase: str = "initialization"
    iteration: int = 0
    max_iterations: int = 50
    total_tokens_used: int = 0


class AgentExecutor:
    """
    Executes the AI agent loop for penetration testing.
    
    This is the core component that:
    1. Sends prompts to Claude with tool definitions
    2. Parses tool_use responses
    3. Routes through HITL approval
    4. Executes approved commands
    5. Feeds results back to context
    """
    
    def __init__(
        self,
        session,  # AgenticSession instance
        playbooks: List[Dict[str, Any]],
        target: str,
        metadata: Dict[str, Any] = None,
        model: str = "claude-sonnet-4-20250514",
        api_key: str = None
    ):
        self.session = session
        self.playbooks = playbooks
        self.target = target
        self.metadata = metadata or {}
        self.model = model
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        
        self.state = AgentState()
        self.system_prompt = transform_playbooks_to_prompt(playbooks, target, metadata)
        
        self._stop_requested = False
        self._thread: Optional[threading.Thread] = None
        
        logger.info(f"AgentExecutor initialized for target: {target}")
        logger.info(f"Playbooks: {[p.get('name', p.get('id')) for p in playbooks]}")
    
    def start(self):
        """Start the agent execution in a background thread"""
        self._stop_requested = False
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()
        logger.info("Agent executor started")
    
    def stop(self):
        """Stop the agent execution"""
        self._stop_requested = True
        if self._thread:
            self._thread.join(timeout=5)
        logger.info("Agent executor stopped")
    
    def _run_loop(self):
        """Main agent loop"""
        try:
            # Initial message to start the assessment
            self.state.messages.append({
                "role": "user",
                "content": f"Begin the penetration test against {self.target}. Follow the playbook guidance and explain your approach."
            })
            
            self.session.emit_event(
                "phase",
                "Starting AI-guided penetration test",
                {"phase": "initialization", "target": self.target}
            )
            
            while not self._stop_requested and self.state.iteration < self.state.max_iterations:
                self.state.iteration += 1
                
                # Check if session is paused
                while self.session.status.value == "paused":
                    if self._stop_requested:
                        return
                    time.sleep(0.5)
                
                # Call Claude API
                response = self._call_claude_api()
                if not response:
                    self.session.emit_event("error", "Failed to get response from Claude API")
                    break
                
                # Process response
                stop_reason = response.get("stop_reason")
                content_blocks = response.get("content", [])
                
                # Extract text and tool_use blocks
                text_content = ""
                tool_uses = []
                
                for block in content_blocks:
                    if block.get("type") == "text":
                        text_content += block.get("text", "")
                    elif block.get("type") == "tool_use":
                        tool_uses.append(block)
                
                # Emit AI thinking
                if text_content:
                    self.session.emit_event(
                        "ai_thinking",
                        text_content,
                        {"iteration": self.state.iteration}
                    )
                    
                    # Check for findings in the text
                    self._extract_findings(text_content)
                
                # Add assistant message to context
                self.state.messages.append({
                    "role": "assistant",
                    "content": content_blocks
                })
                
                # If there are tool calls, process them
                if tool_uses:
                    tool_results = []
                    
                    for tool_use in tool_uses:
                        result = self._process_tool_use(tool_use)
                        tool_results.append(result)
                    
                    # Add tool results to context
                    self.state.messages.append({
                        "role": "user",
                        "content": tool_results
                    })
                
                # Check if we should stop
                if stop_reason == "end_turn" and not tool_uses:
                    # Claude finished without requesting tools - might be done
                    if "complete" in text_content.lower() or "finished" in text_content.lower():
                        break
                
                # Small delay to prevent hammering the API
                time.sleep(1)
            
            # Session complete
            self.session.complete({
                "iterations": self.state.iteration,
                "findings_count": len(self.state.findings),
                "discovered_ports": self.state.discovered_ports
            })
            
        except Exception as e:
            logger.exception(f"Agent executor error: {e}")
            self.session.emit_event("error", str(e))
            self.session.status = self.session.status.__class__.ERROR
    
    def _call_claude_api(self) -> Optional[Dict[str, Any]]:
        """Call Claude API with current context"""
        if not self.api_key:
            logger.error("No Anthropic API key configured")
            return None
        
        try:
            response = requests.post(
                "https://api.anthropic.com/v1/messages",
                headers={
                    "Content-Type": "application/json",
                    "x-api-key": self.api_key,
                    "anthropic-version": "2023-06-01"
                },
                json={
                    "model": self.model,
                    "max_tokens": 4096,
                    "system": self.system_prompt,
                    "tools": TOOL_DEFINITIONS,
                    "messages": self.state.messages
                },
                timeout=120
            )
            
            if response.status_code != 200:
                logger.error(f"Claude API error: {response.status_code} - {response.text}")
                return None
            
            return response.json()
            
        except Exception as e:
            logger.exception(f"Error calling Claude API: {e}")
            return None
    
    def _process_tool_use(self, tool_use: Dict[str, Any]) -> Dict[str, Any]:
        """
        Process a tool_use block from Claude.
        
        1. Assess risk
        2. Request approval if needed
        3. Execute if approved
        4. Return tool_result
        """
        tool_name = tool_use.get("name")
        tool_id = tool_use.get("id")
        tool_input = tool_use.get("input", {})
        
        logger.info(f"Processing tool use: {tool_name}")
        
        # Assess risk
        risk_level = assess_risk(tool_name, tool_input)
        
        # Build command string for display
        command_str = self._build_command_string(tool_name, tool_input)
        
        # Emit AI decision event
        self.session.emit_event(
            "ai_decision",
            f"Requesting: {tool_name}",
            {
                "tool": tool_name,
                "command": command_str,
                "risk_level": risk_level.value,
                "input": tool_input
            }
        )
        
        # Check if approval is needed
        approval_response = self.session.request_approval(
            command=command_str,
            tool=tool_name,
            risk_level=risk_level.value,
            reasoning=f"AI agent requested {tool_name} for target enumeration",
            estimated_impact=self._get_impact_description(tool_name, risk_level)
        )
        
        if not approval_response or not approval_response.get("approved"):
            reason = approval_response.get("reason", "Rejected by operator") if approval_response else "Timeout"
            return {
                "type": "tool_result",
                "tool_use_id": tool_id,
                "content": f"Action rejected: {reason}. Please suggest an alternative approach."
            }
        
        # Check if command was modified
        if approval_response.get("modified_command"):
            command_str = approval_response["modified_command"]
            # Parse modified command back into tool_input if possible
            logger.info(f"Using modified command: {command_str}")
        
        # Execute the tool
        result = self._execute_tool(tool_name, tool_input)
        
        # Parse result for discovered information
        self._parse_tool_result(tool_name, result)
        
        return {
            "type": "tool_result",
            "tool_use_id": tool_id,
            "content": result.get("output", result.get("error", "No output"))
        }
    
    def _build_command_string(self, tool_name: str, tool_input: Dict[str, Any]) -> str:
        """Build a human-readable command string from tool input"""
        if tool_name == "nmap_scan":
            target = tool_input.get("target", "")
            scan_type = tool_input.get("scan_type", "-sV")
            ports = tool_input.get("ports", "")
            cmd = f"nmap {scan_type}"
            if ports:
                cmd += f" -p{ports}"
            cmd += f" {target}"
            return cmd
        
        if tool_name == "gobuster_scan":
            url = tool_input.get("url", "")
            mode = tool_input.get("mode", "dir")
            wordlist = tool_input.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
            return f"gobuster {mode} -u {url} -w {wordlist}"
        
        if tool_name == "nikto_scan":
            target = tool_input.get("target", "")
            return f"nikto -h {target}"
        
        if tool_name == "sqlmap_scan":
            url = tool_input.get("url", "")
            args = tool_input.get("additional_args", "--batch")
            return f"sqlmap -u '{url}' {args}"
        
        if tool_name == "dirb_scan":
            url = tool_input.get("url", "")
            wordlist = tool_input.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
            return f"dirb {url} {wordlist}"
        
        if tool_name == "theharvester_scan":
            domain = tool_input.get("domain", "")
            return f"theHarvester -d {domain} -b all"
        
        if tool_name == "execute_command":
            return tool_input.get("command", "")
        
        return f"{tool_name}({json.dumps(tool_input)})"
    
    def _get_impact_description(self, tool_name: str, risk_level: RiskLevel) -> str:
        """Get a human-readable impact description"""
        impacts = {
            "nmap_scan": "Network traffic to target; may trigger IDS/IPS alerts",
            "gobuster_scan": "HTTP requests to target; will appear in web logs",
            "nikto_scan": "Aggressive web scanning; will be logged and may trigger WAF",
            "sqlmap_scan": "SQL injection testing; may modify data or trigger alerts",
            "dirb_scan": "HTTP requests to target; similar to gobuster",
            "theharvester_scan": "Passive OSINT; minimal target footprint",
            "execute_command": "Custom command execution; impact depends on command"
        }
        
        base_impact = impacts.get(tool_name, "Unknown impact")
        
        if risk_level == RiskLevel.CRITICAL:
            return f"⚠️ CRITICAL: {base_impact}"
        elif risk_level == RiskLevel.HIGH:
            return f"🔶 HIGH RISK: {base_impact}"
        
        return base_impact
    
    def _execute_tool(self, tool_name: str, tool_input: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a tool and return the result"""
        try:
            # Use session's execute_command for actual execution
            command = self._build_command_string(tool_name, tool_input)
            
            result = self.session.execute_command(
                command=command,
                tool=tool_name,
                timeout=tool_input.get("timeout", 300)
            )
            
            return {
                "success": result.get("success", False),
                "output": result.get("stdout", ""),
                "error": result.get("stderr", "")
            }
            
        except Exception as e:
            logger.exception(f"Tool execution error: {e}")
            return {
                "success": False,
                "output": "",
                "error": str(e)
            }
    
    def _parse_tool_result(self, tool_name: str, result: Dict[str, Any]):
        """Parse tool result to extract useful information"""
        output = result.get("output", "")
        
        if tool_name == "nmap_scan":
            # Extract open ports
            port_pattern = r"(\d+)/tcp\s+open\s+(\S+)"
            matches = re.findall(port_pattern, output)
            for port, service in matches:
                if port not in self.state.discovered_ports:
                    self.state.discovered_ports.append(port)
                self.state.discovered_services[port] = service
                self.session.emit_event(
                    "finding",
                    f"Open port discovered: {port}/{service}",
                    {"severity": "info", "port": port, "service": service}
                )
    
    def _extract_findings(self, text: str):
        """Extract findings from AI's text response"""
        # Look for finding patterns
        patterns = [
            (r"🔴\s*CRITICAL[:\s]+(.+?)(?=\n\n|\n🔴|\n🟠|\n🟡|\n🟢|$)", "critical"),
            (r"🟠\s*HIGH[:\s]+(.+?)(?=\n\n|\n🔴|\n🟠|\n🟡|\n🟢|$)", "high"),
            (r"🟡\s*MEDIUM[:\s]+(.+?)(?=\n\n|\n🔴|\n🟠|\n🟡|\n🟢|$)", "medium"),
            (r"🟢\s*LOW[:\s]+(.+?)(?=\n\n|\n🔴|\n🟠|\n🟡|\n🟢|$)", "low"),
        ]
        
        for pattern, severity in patterns:
            matches = re.findall(pattern, text, re.DOTALL | re.IGNORECASE)
            for match in matches:
                finding = {
                    "severity": severity,
                    "description": match.strip()[:500],
                    "timestamp": datetime.now().isoformat()
                }
                self.state.findings.append(finding)
                self.session.add_finding(
                    title=match.strip()[:100],
                    severity=severity,
                    description=match.strip(),
                    tool="ai_analysis"
                )


# =============================================================================
# INTEGRATION FUNCTION
# =============================================================================

def start_agent_for_session(
    session,  # AgenticSession
    playbooks: List[Dict[str, Any]],
    target: str,
    metadata: Dict[str, Any] = None
) -> AgentExecutor:
    """
    Start an agent executor for a given session.
    
    This is the main entry point called by the backend when
    a user launches a pentest.
    
    Args:
        session: AgenticSession instance
        playbooks: List of playbook dictionaries
        target: Target IP/domain/URL
        metadata: Additional context
    
    Returns:
        AgentExecutor instance (already started)
    """
    executor = AgentExecutor(
        session=session,
        playbooks=playbooks,
        target=target,
        metadata=metadata
    )
    
    executor.start()
    return executor


if __name__ == "__main__":
    # Test the prompt generation
    test_playbook = {
        "id": "test_recon",
        "name": "Test Reconnaissance",
        "description": "A test playbook for development",
        "stages": [
            {
                "name": "Network Discovery",
                "steps": [
                    {"name": "Port Scan", "tool": "nmap", "params": {"scan_type": "-sV"}},
                    {"name": "Service Detection", "tool": "nmap", "params": {"scan_type": "-sC"}}
                ]
            },
            {
                "name": "Web Enumeration",
                "condition": "web_ports_open",
                "steps": [
                    {"name": "Nikto Scan", "tool": "nikto"},
                    {"name": "Directory Enum", "tool": "gobuster", "params": {"mode": "dir"}}
                ]
            }
        ]
    }
    
    prompt = transform_playbooks_to_prompt(
        [test_playbook],
        "192.168.1.100",
        {"scope": "Full pentest", "rules_of_engagement": "No DoS attacks"}
    )
    
    print("=" * 80)
    print("GENERATED SYSTEM PROMPT")
    print("=" * 80)
    print(prompt)
    print("=" * 80)
    
    print("\n\nTOOL DEFINITIONS:")
    for tool in TOOL_DEFINITIONS:
        print(f"  - {tool['name']}: {tool['description'][:60]}...")
    
    print("\n\nRISK ASSESSMENT TEST:")
    test_cases = [
        ("nmap_scan", {"target": "192.168.1.1", "scan_type": "-sV"}),
        ("nmap_scan", {"target": "192.168.1.1", "scan_type": "-A --script=vuln"}),
        ("sqlmap_scan", {"url": "http://test.com?id=1"}),
        ("sqlmap_scan", {"url": "http://test.com?id=1", "additional_args": "--dump"}),
        ("theharvester_scan", {"domain": "example.com"}),
        ("execute_command", {"command": "whoami"}),
        ("execute_command", {"command": "rm -rf /"}),
    ]
    
    for tool, inputs in test_cases:
        risk = assess_risk(tool, inputs)
        print(f"  {tool}({inputs}) -> {risk.value}")
