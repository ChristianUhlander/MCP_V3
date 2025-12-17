#!/usr/bin/env python3
import subprocess, threading, time, uuid, logging
from datetime import datetime
from typing import Dict, Any, Optional, List
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger(__name__)

class JobStatus(Enum):
    PENDING = 'pending'
    RUNNING = 'running'
    COMPLETED = 'completed'
    FAILED = 'failed'
    STALLED = 'stalled'
    CANCELLED = 'cancelled'
    TIMEOUT = 'timeout'

@dataclass
class Job:
    job_id: str
    command: List[str]
    status: JobStatus
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    stdout: str = ''
    stderr: str = ''
    return_code: Optional[int] = None
    last_output_at: Optional[datetime] = None
    stall_timeout: int = 120
    max_timeout: int = 3600
    process: Optional[subprocess.Popen] = None
    
    def to_dict(self):
        return {'job_id': self.job_id, 'command': ' '.join(self.command), 'status': self.status.value,
                'created_at': self.created_at.isoformat(),
                'started_at': self.started_at.isoformat() if self.started_at else None,
                'completed_at': self.completed_at.isoformat() if self.completed_at else None,
                'duration_seconds': ((self.completed_at or datetime.now()) - self.started_at).total_seconds() if self.started_at else 0,
                'stdout_length': len(self.stdout), 'stderr_length': len(self.stderr),
                'return_code': self.return_code, 'is_stalled': self.status == JobStatus.STALLED,
                'last_output_seconds_ago': (datetime.now() - self.last_output_at).total_seconds() if self.last_output_at else None}

class AsyncJobManager:
    def __init__(self, stall_timeout=120, max_timeout=3600):
        self.jobs = {}
        self.default_stall_timeout = stall_timeout
        self.default_max_timeout = max_timeout
        self._lock = threading.Lock()
        self._monitor = threading.Thread(target=self._monitor_jobs, daemon=True)
        self._monitor.start()
    
    def start_job(self, command, stall_timeout=None, max_timeout=None):
        job_id = str(uuid.uuid4())[:8]
        job = Job(job_id=job_id, command=command, status=JobStatus.PENDING, created_at=datetime.now(),
                  stall_timeout=stall_timeout or self.default_stall_timeout, max_timeout=max_timeout or self.default_max_timeout)
        with self._lock: self.jobs[job_id] = job
        threading.Thread(target=self._run, args=(job_id,), daemon=True).start()
        return job_id
    
    def _run(self, job_id):
        with self._lock: job = self.jobs.get(job_id)
        if not job: return
        try:
            job.status, job.started_at, job.last_output_at = JobStatus.RUNNING, datetime.now(), datetime.now()
            p = subprocess.Popen(job.command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
            job.process = p
            def read_out():
                for line in iter(p.stdout.readline, ''):
                    with self._lock: job.stdout += line; job.last_output_at = datetime.now()
            def read_err():
                for line in iter(p.stderr.readline, ''):
                    with self._lock: job.stderr += line; job.last_output_at = datetime.now()
            t1, t2 = threading.Thread(target=read_out, daemon=True), threading.Thread(target=read_err, daemon=True)
            t1.start(); t2.start(); p.wait(); t1.join(5); t2.join(5)
            with self._lock:
                if job.status == JobStatus.RUNNING:
                    job.return_code = p.returncode
                    job.status = JobStatus.COMPLETED if p.returncode == 0 else JobStatus.FAILED
                    job.completed_at = datetime.now()
        except Exception as e:
            with self._lock: job.status = JobStatus.FAILED; job.stderr += str(e); job.completed_at = datetime.now()
    
    def _monitor_jobs(self):
        while True:
            time.sleep(10)
            with self._lock:
                for jid, job in list(self.jobs.items()):
                    if job.status != JobStatus.RUNNING: continue
                    now = datetime.now()
                    if job.last_output_at and (now - job.last_output_at).total_seconds() > job.stall_timeout:
                        job.status = JobStatus.STALLED
                        if job.process: job.process.terminate()
                        job.completed_at = now
                    elif job.started_at and (now - job.started_at).total_seconds() > job.max_timeout:
                        job.status = JobStatus.TIMEOUT
                        if job.process: job.process.terminate()
                        job.completed_at = now
    
    def get_status(self, job_id):
        with self._lock:
            job = self.jobs.get(job_id)
            return job.to_dict() if job else None
    
    def get_output(self, job_id, tail=0):
        with self._lock:
            job = self.jobs.get(job_id)
            if not job: return None
            return {'job_id': job_id, 'status': job.status.value,
                    'stdout': job.stdout[-tail:] if tail else job.stdout,
                    'stderr': job.stderr[-tail:] if tail else job.stderr,
                    'return_code': job.return_code,
                    'is_complete': job.status.value in ['completed','failed','stalled','cancelled','timeout']}
    
    def cancel_job(self, job_id):
        with self._lock:
            job = self.jobs.get(job_id)
            if not job or job.status != JobStatus.RUNNING: return False
            job.status = JobStatus.CANCELLED
            if job.process: job.process.terminate()
            job.completed_at = datetime.now()
            return True
    
    def list_jobs(self, status=None):
        with self._lock:
            jobs = [j for j in self.jobs.values() if not status or j.status.value == status]
            return [j.to_dict() for j in jobs]

job_manager = AsyncJobManager()
