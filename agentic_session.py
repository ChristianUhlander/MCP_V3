#!/usr/bin/env python3
"""
Agentic Session Manager for Human-in-the-Loop Penetration Testing
"""

import json
import logging
import os
import uuid
import threading
import queue
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional, Dict, Any, List, Callable
import subprocess

logger = logging.getLogger(__name__)


class SessionStatus(Enum):
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    WAITING_APPROVAL = "waiting_approval"
    COMPLETED = "completed"
    ERROR = "error"
    STOPPED = "stopped"


class EventType(Enum):
    AI_THINKING = "ai_thinking"
    AI_DECISION = "ai_decision"
    COMMAND = "command"
    STDOUT = "stdout"
    STDERR = "stderr"
    FINDING = "finding"
    PHASE = "phase"
    APPROVAL_REQUIRED = "approval_required"
    APPROVAL_RESPONSE = "approval_response"
    HUMAN_INPUT = "human_input"
    SYSTEM = "system"
    ERROR = "error"
    SESSION_COMPLETE = "session_complete"


@dataclass
class SessionEvent:
    type: str
    content: str
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self):
        return {
            "type": self.type,
            "content": self.content,
            "timestamp": self.timestamp,
            "metadata": self.metadata
        }


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    description: str
    evidence: str = ""
    tool: str = ""
    timestamp: datetime = field(default_factory=datetime.now)
    
    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "evidence": self.evidence,
            "tool": self.tool,
            "timestamp": self.timestamp.isoformat()
        }


class AgenticSession:
    def __init__(
        self,
        session_id: str,
        target: str,
        config: Dict[str, Any] = None,
        playbook_id: str = None,
        on_event: Callable[[SessionEvent], None] = None
    ):
        self.session_id = session_id
        self.target = target
        self.config = config or {}
        self.playbook_id = playbook_id
        self.on_event = on_event
        
        self.status = SessionStatus.IDLE
        self.events: List[SessionEvent] = []
        self.findings: List[Finding] = []
        self.pending_approvals: Dict[str, Dict] = {}
        
        self.start_time: Optional[datetime] = None
        self.end_time: Optional[datetime] = None
        
        self._stop_event = threading.Event()
        self._pause_event = threading.Event()
        self._approval_event = threading.Event()
        self._current_approval_response: Optional[Dict] = None
        
        self.message_queue = queue.Queue()
        
        self.automation_mode = config.get("automation_mode", "human_approval")
        self.approval_threshold = config.get("approval_threshold", "medium")
        self.approval_required_levels = self._get_approval_levels()
    
    def _get_approval_levels(self) -> List[str]:
        levels = {
            "low": ["critical"],
            "medium": ["high", "critical"],
            "high": ["medium", "high", "critical"],
            "critical": ["low", "medium", "high", "critical"]
        }
        return levels.get(self.approval_threshold, ["high", "critical"])
    
    def emit_event(self, event_type: str, content: str, metadata: Dict = None):
        event = SessionEvent(type=event_type, content=content, metadata=metadata or {})
        self.events.append(event)
        self.message_queue.put(event.to_dict())
        if self.on_event:
            self.on_event(event)
        logger.debug(f"Session {self.session_id}: {event_type} - {content[:100]}")
    
    def request_approval(self, command: str, tool: str, risk_level: str, reasoning: str, estimated_impact: str) -> Optional[Dict]:
        if self.automation_mode == "fully_automatic":
            return {"approved": True}
        
        if self.automation_mode == "human_approval" and risk_level not in self.approval_required_levels:
            return {"approved": True}
        
        approval_id = str(uuid.uuid4())[:8]
        self.pending_approvals[approval_id] = {
            "command": command, "tool": tool, "risk_level": risk_level,
            "reasoning": reasoning, "estimated_impact": estimated_impact
        }
        self.status = SessionStatus.WAITING_APPROVAL
        
        self.emit_event(
            EventType.APPROVAL_REQUIRED.value,
            f"Approval required for {tool} command",
            {
                "approval_id": approval_id, "command": command, "tool": tool,
                "risk_level": risk_level, "reasoning": reasoning,
                "estimated_impact": estimated_impact
            }
        )
        
        self._approval_event.clear()
        self._current_approval_response = None
        
        if self._approval_event.wait(timeout=300):
            response = self._current_approval_response
            self.pending_approvals.pop(approval_id, None)
            self.status = SessionStatus.RUNNING
            return response
        else:
            self.pending_approvals.pop(approval_id, None)
            self.status = SessionStatus.RUNNING
            return {"approved": False, "reason": "Timeout"}
    
    def handle_approval_response(self, approval_id: str, approved: bool, modified_command: str = None, reason: str = None):
        self._current_approval_response = {
            "approved": approved, "modified_command": modified_command, "reason": reason
        }
        status = "approved" if approved else ("modified" if modified_command else "rejected")
        self.emit_event(
            EventType.APPROVAL_RESPONSE.value,
            f"Action {status}" + (f": {modified_command}" if modified_command else ""),
            {"approval_id": approval_id, "approved": approved, "modified_command": modified_command}
        )
        self._approval_event.set()
    
    def handle_human_input(self, content: str):
        self.emit_event(EventType.HUMAN_INPUT.value, content, {"source": "human"})
    
    def execute_command(self, command: str, tool: str = "shell", timeout: int = 300) -> Dict:
        self.emit_event(EventType.COMMAND.value, command, {"tool": tool})
        
        try:
            process = subprocess.Popen(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            stdout_lines, stderr_lines = [], []
            
            for line in iter(process.stdout.readline, ''):
                if self._stop_event.is_set():
                    process.terminate()
                    break
                while self._pause_event.is_set():
                    if self._stop_event.is_set():
                        process.terminate()
                        break
                    self._pause_event.wait(0.1)
                stdout_lines.append(line.strip())
                self.emit_event(EventType.STDOUT.value, line.strip())
            
            stderr = process.stderr.read()
            if stderr:
                for line in stderr.strip().split('\n'):
                    stderr_lines.append(line)
                    self.emit_event(EventType.STDERR.value, line)
            
            process.wait()
            return {"success": process.returncode == 0, "stdout": '\n'.join(stdout_lines), "stderr": '\n'.join(stderr_lines), "return_code": process.returncode}
        except Exception as e:
            self.emit_event(EventType.ERROR.value, str(e))
            return {"success": False, "error": str(e)}
    
    def add_finding(self, title: str, severity: str, description: str, evidence: str = "", tool: str = ""):
        finding = Finding(id=f"finding-{len(self.findings)+1}", title=title, severity=severity, description=description, evidence=evidence, tool=tool)
        self.findings.append(finding)
        self.emit_event(EventType.FINDING.value, title, {"severity": severity, "description": description, "evidence": evidence, "tool": tool})
    
    def transition_phase(self, phase: str, message: str = ""):
        self.emit_event(EventType.PHASE.value, message or f"Transitioning to {phase} phase", {"phase": phase})
    
    def pause(self):
        self._pause_event.set()
        self.status = SessionStatus.PAUSED
        self.emit_event(EventType.SYSTEM.value, "Session paused")
    
    def resume(self):
        self._pause_event.clear()
        self.status = SessionStatus.RUNNING
        self.emit_event(EventType.SYSTEM.value, "Session resumed")
    
    def stop(self):
        self._stop_event.set()
        self._pause_event.clear()
        self._approval_event.set()
        self.status = SessionStatus.STOPPED
        self.end_time = datetime.now()
        self.emit_event(EventType.SYSTEM.value, "Session stopped by user")
    
    def complete(self, results: Dict = None):
        self.status = SessionStatus.COMPLETED
        self.end_time = datetime.now()
        summary = {
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "duration_seconds": (self.end_time - self.start_time).total_seconds() if self.start_time else 0,
            "events_count": len(self.events),
            **(results or {})
        }
        self.emit_event(EventType.SESSION_COMPLETE.value, f"Session completed with {len(self.findings)} findings", {"results": summary})
    
    def get_state(self) -> Dict:
        return {
            "session_id": self.session_id, "target": self.target, "status": self.status.value,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "events_count": len(self.events), "findings_count": len(self.findings),
            "pending_approvals": list(self.pending_approvals.keys())
        }


class AgenticSessionManager:
    def __init__(self):
        self.sessions: Dict[str, AgenticSession] = {}
        self._lock = threading.Lock()
    
    def create_session(self, target: str, config: Dict[str, Any] = None, playbook_id: str = None) -> AgenticSession:
        session_id = str(uuid.uuid4())[:8]
        session = AgenticSession(session_id=session_id, target=target, config=config, playbook_id=playbook_id)
        with self._lock:
            self.sessions[session_id] = session
        logger.info(f"Created session {session_id} for target {target}")
        return session
    
    def get_session(self, session_id: str) -> Optional[AgenticSession]:
        return self.sessions.get(session_id)
    
    def list_sessions(self) -> List[Dict]:
        return [s.get_state() for s in self.sessions.values()]
    
    def remove_session(self, session_id: str):
        with self._lock:
            if session_id in self.sessions:
                self.sessions[session_id].stop()
                del self.sessions[session_id]


session_manager = AgenticSessionManager()
