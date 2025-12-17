#!/usr/bin/env python3

"""
Playbook Engine Module for Kali MCP Server v4

This module provides the PlaybookEngine class that:
- Loads playbook definitions from JSON files
- Executes playbook workflows step-by-step
- Tracks execution state and results
- Integrates with existing tool execution functions
"""

import json
import logging
import os
import time
import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional, Callable
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger(__name__)


class ExecutionStatus(Enum):
    """Playbook execution status states"""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    PARTIAL = "partial"  # Some steps succeeded, some failed
    CANCELLED = "cancelled"


@dataclass
class StepResult:
    """Result of a single playbook step execution"""
    step_name: str
    tool: str
    status: str
    output: str = ""
    error: str = ""
    duration_seconds: float = 0.0
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


@dataclass
class StageResult:
    """Result of a playbook stage execution"""
    stage_name: str
    status: str
    steps: List[StepResult] = field(default_factory=list)
    duration_seconds: float = 0.0


@dataclass
class PlaybookExecution:
    """Tracks a complete playbook execution"""
    execution_id: str
    playbook_id: str
    target: str
    workspace: str
    status: ExecutionStatus
    started_at: str
    completed_at: Optional[str] = None
    stages: List[StageResult] = field(default_factory=list)
    params: Dict[str, Any] = field(default_factory=dict)
    discovered_ports: List[str] = field(default_factory=list)
    

class PlaybookEngine:
    """
    Engine for loading and executing security playbooks.
    
    Integrates with Kali MCP Server v4 to execute reconnaissance
    and security testing workflows.
    """
    
    def __init__(self, server_url: str = "http://localhost:5000", 
                 timeout: int = 3600,
                 tool_executor: Optional[Callable] = None):
        """
        Initialize the PlaybookEngine.
        
        Args:
            server_url: Base URL of the Kali MCP Server
            timeout: Default timeout for operations in seconds
            tool_executor: Optional callable for executing tools
                          Signature: (tool_name, params) -> dict
        """
        self.server_url = server_url
        self.timeout = timeout
        self.tool_executor = tool_executor
        self.playbooks: Dict[str, Dict[str, Any]] = {}
        self.executions: Dict[str, PlaybookExecution] = {}
        self._lock = threading.Lock()
        
        # Load playbooks on initialization
        self._load_all_playbooks()
        
        logger.info(f"PlaybookEngine initialized with {len(self.playbooks)} playbooks")
    
    def _get_playbooks_directory(self) -> Path:
        """Get the playbooks directory path"""
        current_dir = Path(__file__).parent
        return current_dir / "playbooks"
    
    def _load_playbook_file(self, filepath: Path) -> List[Dict[str, Any]]:
        """
        Load playbooks from a JSON file.
        
        Args:
            filepath: Path to the JSON file
            
        Returns:
            List of playbook dictionaries
        """
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)
                # Handle both single playbook dict and list of playbooks
                if isinstance(data, dict):
                    return [data]
                return data
        except FileNotFoundError:
            logger.error(f"Playbook file not found: {filepath}")
            return []
        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in {filepath}: {e}")
            return []
        except Exception as e:
            logger.error(f"Error loading {filepath}: {e}")
            return []
    
    def _load_all_playbooks(self):
        """Load all playbook definitions from JSON files"""
        playbooks_dir = self._get_playbooks_directory()
        
        if not playbooks_dir.exists():
            logger.warning(f"Playbooks directory not found: {playbooks_dir}")
            return
        
        # Recursively find all JSON files
        for json_file in playbooks_dir.rglob("*.json"):
            logger.info(f"Loading playbook file: {json_file}")
            playbooks = self._load_playbook_file(json_file)
            
            for playbook in playbooks:
                # Get playbook ID from either 'id' or 'playbook_id'
                playbook_id = playbook.get('id') or playbook.get('playbook_id')
                if playbook_id:
                    # Normalize the structure
                    if 'id' not in playbook and 'playbook_id' in playbook:
                        playbook['id'] = playbook['playbook_id']
                    self.playbooks[playbook_id] = playbook
                    logger.debug(f"Loaded playbook: {playbook_id}")
                else:
                    logger.warning(f"Playbook missing ID in {json_file}")
        
        logger.info(f"Loaded {len(self.playbooks)} playbooks total")
    
    def register_playbook(self, playbook: Dict[str, Any]) -> bool:
        """
        Register a playbook manually.
        
        Args:
            playbook: Playbook definition dictionary
            
        Returns:
            True if successful, False otherwise
        """
        playbook_id = playbook.get('id') or playbook.get('playbook_id')
        if not playbook_id:
            logger.error("Cannot register playbook without ID")
            return False
        
        with self._lock:
            self.playbooks[playbook_id] = playbook
        
        logger.info(f"Registered playbook: {playbook_id}")
        return True
    
    def list_playbooks(self, tags: Optional[List[str]] = None, 
                       page: int = 1, 
                       per_page: int = 10) -> Dict[str, Any]:
        """
        List all available playbooks with optional filtering.
        
        Args:
            tags: Optional list of tags to filter by
            page: Page number for pagination
            per_page: Results per page
            
        Returns:
            Dictionary with playbooks and pagination info
        """
        playbooks = list(self.playbooks.values())
        
        # Filter by tags if provided
        if tags:
            playbooks = [
                p for p in playbooks 
                if any(t in p.get('tags', []) for t in tags)
            ]
        
        # Calculate pagination
        total = len(playbooks)
        start = (page - 1) * per_page
        end = start + per_page
        paginated = playbooks[start:end]
        
        # Return summary info for each playbook
        return {
            "playbooks": [
                {
                    "id": p.get('id') or p.get('playbook_id'),
                    "name": p.get('name', 'Unnamed'),
                    "description": p.get('description', '')[:200] + '...' if len(p.get('description', '')) > 200 else p.get('description', ''),
                    "tags": p.get('tags', []),
                    "version": p.get('version', '1.0.0'),
                    "estimated_duration": p.get('estimated_duration', 'Unknown'),
                    "risk_level": p.get('risk_level', 'Unknown'),
                    "stage_count": len(p.get('stages', []))
                }
                for p in paginated
            ],
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total": total,
                "total_pages": (total + per_page - 1) // per_page
            }
        }
    
    def get_playbook(self, playbook_id: str) -> Optional[Dict[str, Any]]:
        """
        Get detailed information about a specific playbook.
        
        Args:
            playbook_id: ID of the playbook
            
        Returns:
            Full playbook definition or None if not found
        """
        return self.playbooks.get(playbook_id)
    
    def get_tags(self) -> List[str]:
        """
        Get all unique tags across all playbooks.
        
        Returns:
            List of unique tags
        """
        tags = set()
        for playbook in self.playbooks.values():
            tags.update(playbook.get('tags', []))
        return sorted(list(tags))
    
    def set_tool_executor(self, executor: Callable):
        """
        Set the tool executor function.
        
        Args:
            executor: Callable with signature (tool_name, params, target) -> dict
        """
        self.tool_executor = executor
    
    def _execute_step(self, step: Dict[str, Any], target: str, 
                      context: Dict[str, Any]) -> StepResult:
        """
        Execute a single playbook step.
        
        Args:
            step: Step definition
            target: Target for the step
            context: Execution context with discovered data
            
        Returns:
            StepResult with execution outcome
        """
        step_name = step.get('name', 'Unnamed Step')
        tool = step.get('tool', 'unknown')
        params = step.get('params', {}).copy()
        timeout = step.get('timeout', self.timeout)
        
        start_time = time.time()
        
        try:
            # Replace dynamic placeholders in params
            for key, value in params.items():
                if isinstance(value, str):
                    # Replace {discovered_ports} with actual ports
                    if '{discovered_ports}' in value:
                        ports = ','.join(context.get('discovered_ports', ['80', '443']))
                        params[key] = value.replace('{discovered_ports}', ports)
            
            # Add target to params if not present
            if 'target' not in params:
                params['target'] = target
            
            logger.info(f"Executing step: {step_name} with tool: {tool}")
            
            # Execute using the tool executor if available
            if self.tool_executor:
                result = self.tool_executor(tool, params, target, timeout)
            else:
                # Fallback - return placeholder
                result = {
                    "success": False,
                    "stdout": "",
                    "stderr": "No tool executor configured",
                    "return_code": -1
                }
            
            duration = time.time() - start_time
            
            if result.get('success', False):
                return StepResult(
                    step_name=step_name,
                    tool=tool,
                    status="success",
                    output=result.get('stdout', ''),
                    duration_seconds=duration
                )
            else:
                return StepResult(
                    step_name=step_name,
                    tool=tool,
                    status="failed",
                    output=result.get('stdout', ''),
                    error=result.get('stderr', ''),
                    duration_seconds=duration
                )
                
        except Exception as e:
            duration = time.time() - start_time
            logger.error(f"Step execution error: {e}")
            return StepResult(
                step_name=step_name,
                tool=tool,
                status="error",
                error=str(e),
                duration_seconds=duration
            )
    
    def _check_condition(self, condition: str, context: Dict[str, Any]) -> bool:
        """
        Check if a step/stage condition is met.
        
        Args:
            condition: Condition string (e.g., 'web_ports_open', 'port_445_open')
            context: Execution context with discovered data
            
        Returns:
            True if condition is met, False otherwise
        """
        discovered_ports = context.get('discovered_ports', [])
        
        # Port-specific conditions
        if condition.startswith('port_') and condition.endswith('_open'):
            port = condition.replace('port_', '').replace('_open', '')
            return port in discovered_ports
        
        # Web ports condition
        if condition == 'web_ports_open':
            web_ports = ['80', '443', '8080', '8443', '8000', '8888']
            return any(p in discovered_ports for p in web_ports)
        
        # SMB detected
        if condition in ['smb_detected', 'port_445_open', 'port_139_open']:
            return '445' in discovered_ports or '139' in discovered_ports
        
        # Database detected
        if condition == 'database_detected':
            db_ports = ['3306', '5432', '1433', '27017', '6379', '1521']
            return any(p in discovered_ports for p in db_ports)
        
        # Mail detected
        if condition in ['mail_detected', 'smtp_ports_open']:
            mail_ports = ['25', '465', '587', '110', '143', '993', '995']
            return any(p in discovered_ports for p in mail_ports)
        
        # WordPress detected (would need to check nikto/gobuster output)
        if condition == 'wordpress_detected':
            return context.get('wordpress_detected', False)
        
        # Default to true for unknown conditions (skip check)
        logger.warning(f"Unknown condition: {condition}, defaulting to True")
        return True
    
    def execute_playbook(self, playbook_id: str, target: str,
                         params: Optional[Dict[str, Any]] = None,
                         workspace: str = "default") -> Dict[str, Any]:
        """
        Execute a complete playbook workflow.
        
        Args:
            playbook_id: ID of the playbook to execute
            target: Target for the playbook (domain, IP, URL)
            params: Optional additional parameters
            workspace: Recon-ng workspace to use
            
        Returns:
            Execution results dictionary
        """
        playbook = self.get_playbook(playbook_id)
        
        if not playbook:
            return {
                "success": False,
                "error": f"Playbook not found: {playbook_id}"
            }
        
        # Create execution record
        execution_id = str(uuid.uuid4())[:8]
        execution = PlaybookExecution(
            execution_id=execution_id,
            playbook_id=playbook_id,
            target=target,
            workspace=workspace,
            status=ExecutionStatus.RUNNING,
            started_at=datetime.now().isoformat(),
            params=params or {}
        )
        
        with self._lock:
            self.executions[execution_id] = execution
        
        # Execution context for tracking discovered data
        context = {
            'discovered_ports': [],
            'discovered_hosts': [],
            'discovered_subdomains': [],
            'wordpress_detected': False,
            'workspace': workspace
        }
        
        stages = playbook.get('stages', [])
        total_steps = sum(len(s.get('steps', [])) for s in stages)
        completed_steps = 0
        failed_steps = 0
        
        logger.info(f"Starting playbook {playbook_id} against {target}")
        logger.info(f"Total stages: {len(stages)}, Total steps: {total_steps}")
        
        try:
            for stage in stages:
                stage_name = stage.get('name', 'Unnamed Stage')
                stage_condition = stage.get('condition')
                
                # Check stage condition
                if stage_condition and not self._check_condition(stage_condition, context):
                    logger.info(f"Skipping stage '{stage_name}' - condition not met: {stage_condition}")
                    continue
                
                logger.info(f"Executing stage: {stage_name}")
                stage_start = time.time()
                stage_result = StageResult(stage_name=stage_name, status="running")
                
                for step in stage.get('steps', []):
                    step_condition = step.get('condition')
                    
                    # Check step condition
                    if step_condition and not self._check_condition(step_condition, context):
                        logger.info(f"Skipping step - condition not met: {step_condition}")
                        continue
                    
                    # Execute the step
                    step_result = self._execute_step(step, target, context)
                    stage_result.steps.append(step_result)
                    
                    if step_result.status == "success":
                        completed_steps += 1
                        # Parse output for discovered ports (basic example)
                        if 'open' in step_result.output.lower():
                            # Extract ports from nmap-style output
                            import re
                            ports = re.findall(r'(\d+)/tcp\s+open', step_result.output)
                            context['discovered_ports'].extend(ports)
                            execution.discovered_ports = list(set(context['discovered_ports']))
                    else:
                        failed_steps += 1
                
                stage_result.duration_seconds = time.time() - stage_start
                stage_result.status = "completed" if failed_steps == 0 else "partial"
                execution.stages.append(stage_result)
            
            # Determine final status
            if failed_steps == 0:
                execution.status = ExecutionStatus.COMPLETED
            elif completed_steps > 0:
                execution.status = ExecutionStatus.PARTIAL
            else:
                execution.status = ExecutionStatus.FAILED
            
            execution.completed_at = datetime.now().isoformat()
            
            return {
                "success": True,
                "execution_id": execution_id,
                "playbook_id": playbook_id,
                "target": target,
                "status": execution.status.value,
                "stages_completed": len(execution.stages),
                "steps_completed": completed_steps,
                "steps_failed": failed_steps,
                "discovered_ports": execution.discovered_ports,
                "started_at": execution.started_at,
                "completed_at": execution.completed_at,
                "stages": [
                    {
                        "name": s.stage_name,
                        "status": s.status,
                        "duration": s.duration_seconds,
                        "steps": [
                            {
                                "name": st.step_name,
                                "tool": st.tool,
                                "status": st.status,
                                "duration": st.duration_seconds
                            }
                            for st in s.steps
                        ]
                    }
                    for s in execution.stages
                ]
            }
            
        except Exception as e:
            logger.error(f"Playbook execution error: {e}")
            execution.status = ExecutionStatus.FAILED
            execution.completed_at = datetime.now().isoformat()
            
            return {
                "success": False,
                "execution_id": execution_id,
                "error": str(e),
                "status": ExecutionStatus.FAILED.value,
                "stages_completed": len(execution.stages),
                "steps_completed": completed_steps,
                "steps_failed": failed_steps
            }
    
    def get_execution(self, execution_id: str) -> Optional[PlaybookExecution]:
        """
        Get details of a playbook execution.
        
        Args:
            execution_id: ID of the execution
            
        Returns:
            PlaybookExecution object or None
        """
        return self.executions.get(execution_id)
    
    def get_playbook_count(self) -> int:
        """Get the total number of loaded playbooks"""
        return len(self.playbooks)


# Convenience function to get all playbooks (for compatibility with server imports)
def get_all_playbooks() -> List[Dict[str, Any]]:
    """
    Get all playbook definitions.
    
    This function is imported by kali_server_v4.py
    
    Returns:
        List of all playbook dictionaries
    """
    engine = PlaybookEngine()
    return list(engine.playbooks.values())


if __name__ == "__main__":
    # Test the playbook engine
    print("Testing PlaybookEngine...")
    
    engine = PlaybookEngine()
    
    print(f"\nLoaded {engine.get_playbook_count()} playbooks:")
    result = engine.list_playbooks()
    
    for pb in result['playbooks']:
        print(f"  - {pb['id']}: {pb['name']}")
        print(f"    Tags: {pb['tags']}")
        print(f"    Duration: {pb['estimated_duration']}")
        print(f"    Stages: {pb['stage_count']}")
        print()
    
    print("\nAvailable tags:", engine.get_tags())
    
    print("\n✅ PlaybookEngine test complete!")
