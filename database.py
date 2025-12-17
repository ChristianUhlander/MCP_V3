#!/usr/bin/env python3
"""
PostgreSQL Database Module for MCP-Kali-Server
Handles persistence for chat logs, prompts, sessions, and findings.
"""

import os
import json
import logging
from datetime import datetime
from typing import Dict, Any, List, Optional
from contextlib import contextmanager

# PostgreSQL adapter
try:
    import psycopg2
    from psycopg2 import pool
    from psycopg2.extras import RealDictCursor, Json
    POSTGRES_AVAILABLE = True
except ImportError:
    POSTGRES_AVAILABLE = False
    print("Warning: psycopg2 not installed. Run: pip install psycopg2-binary --break-system-packages")

logger = logging.getLogger(__name__)

# ==================== DATABASE CONFIGURATION ====================

DB_CONFIG = {
    'host': os.environ.get('POSTGRES_HOST', 'localhost'),
    'port': int(os.environ.get('POSTGRES_PORT', 5432)),
    'database': os.environ.get('POSTGRES_DB', 'kali_mcp'),
    'user': os.environ.get('POSTGRES_USER', 'kali'),
    'password': os.environ.get('POSTGRES_PASSWORD', 'kali'),
}

# Connection pool
connection_pool = None


# ==================== CONNECTION MANAGEMENT ====================

def init_db(min_connections: int = 1, max_connections: int = 10):
    """Initialize the database connection pool and create tables."""
    global connection_pool
    
    if not POSTGRES_AVAILABLE:
        logger.error("PostgreSQL not available - psycopg2 not installed")
        return False
    
    try:
        connection_pool = psycopg2.pool.ThreadedConnectionPool(
            min_connections,
            max_connections,
            **DB_CONFIG
        )
        logger.info(f"Database connection pool created: {DB_CONFIG['host']}:{DB_CONFIG['port']}/{DB_CONFIG['database']}")
        
        # Create tables
        create_tables()
        return True
        
    except Exception as e:
        logger.error(f"Failed to initialize database: {e}")
        return False


def close_db():
    """Close all database connections."""
    global connection_pool
    if connection_pool:
        connection_pool.closeall()
        logger.info("Database connection pool closed")


@contextmanager
def get_connection():
    """Get a connection from the pool."""
    conn = None
    try:
        conn = connection_pool.getconn()
        yield conn
        conn.commit()
    except Exception as e:
        if conn:
            conn.rollback()
        raise e
    finally:
        if conn:
            connection_pool.putconn(conn)


@contextmanager
def get_cursor(dict_cursor: bool = True):
    """Get a cursor from a pooled connection."""
    with get_connection() as conn:
        cursor_factory = RealDictCursor if dict_cursor else None
        cursor = conn.cursor(cursor_factory=cursor_factory)
        try:
            yield cursor
        finally:
            cursor.close()


# ==================== SCHEMA CREATION ====================

def create_tables():
    """Create all database tables if they don't exist."""
    
    schema = """
    -- Chat conversations
    CREATE TABLE IF NOT EXISTS conversations (
        id SERIAL PRIMARY KEY,
        conversation_id VARCHAR(64) UNIQUE NOT NULL,
        title VARCHAR(255),
        provider VARCHAR(32) DEFAULT 'openai',
        model VARCHAR(64),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        metadata JSONB DEFAULT '{}'
    );
    
    -- Chat messages
    CREATE TABLE IF NOT EXISTS messages (
        id SERIAL PRIMARY KEY,
        conversation_id VARCHAR(64) REFERENCES conversations(conversation_id) ON DELETE CASCADE,
        role VARCHAR(32) NOT NULL,  -- 'user', 'assistant', 'system'
        content TEXT NOT NULL,
        tokens_used INTEGER,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        metadata JSONB DEFAULT '{}'
    );
    CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages(conversation_id);
    CREATE INDEX IF NOT EXISTS idx_messages_created ON messages(created_at);
    
    -- Prompt library
    CREATE TABLE IF NOT EXISTS prompts (
        id SERIAL PRIMARY KEY,
        prompt_id VARCHAR(64) UNIQUE NOT NULL,
        name VARCHAR(255) NOT NULL,
        category VARCHAR(64) NOT NULL,  -- reconnaissance, web, api, network, wireless, social, custom
        description TEXT,
        prompt_template TEXT NOT NULL,
        variables JSONB DEFAULT '[]',
        tags JSONB DEFAULT '[]',
        difficulty VARCHAR(32) DEFAULT 'intermediate',  -- beginner, intermediate, advanced, expert
        estimated_time VARCHAR(64),
        is_builtin BOOLEAN DEFAULT FALSE,
        is_favorite BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_prompts_category ON prompts(category);
    CREATE INDEX IF NOT EXISTS idx_prompts_favorite ON prompts(is_favorite);
    
    -- Pentest sessions
    CREATE TABLE IF NOT EXISTS sessions (
        id SERIAL PRIMARY KEY,
        session_id VARCHAR(64) UNIQUE NOT NULL,
        target VARCHAR(255) NOT NULL,
        status VARCHAR(32) DEFAULT 'pending',  -- pending, running, paused, completed, failed, stopped
        automation_mode VARCHAR(32) DEFAULT 'human_approval',
        approval_threshold VARCHAR(32) DEFAULT 'medium',
        playbook_ids JSONB DEFAULT '[]',
        config JSONB DEFAULT '{}',
        metadata JSONB DEFAULT '{}',
        started_at TIMESTAMP,
        completed_at TIMESTAMP,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);
    CREATE INDEX IF NOT EXISTS idx_sessions_target ON sessions(target);
    
    -- Session events (command executions, findings, approvals)
    CREATE TABLE IF NOT EXISTS session_events (
        id SERIAL PRIMARY KEY,
        session_id VARCHAR(64) REFERENCES sessions(session_id) ON DELETE CASCADE,
        event_type VARCHAR(64) NOT NULL,  -- command_proposed, command_approved, command_rejected, command_executed, finding, error, info
        severity VARCHAR(32),  -- info, low, medium, high, critical
        title VARCHAR(255),
        description TEXT,
        command TEXT,
        output TEXT,
        metadata JSONB DEFAULT '{}',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_events_session ON session_events(session_id);
    CREATE INDEX IF NOT EXISTS idx_events_type ON session_events(event_type);
    CREATE INDEX IF NOT EXISTS idx_events_severity ON session_events(severity);
    
    -- Findings/Vulnerabilities
    CREATE TABLE IF NOT EXISTS findings (
        id SERIAL PRIMARY KEY,
        finding_id VARCHAR(64) UNIQUE NOT NULL,
        session_id VARCHAR(64) REFERENCES sessions(session_id) ON DELETE SET NULL,
        target VARCHAR(255),
        title VARCHAR(255) NOT NULL,
        description TEXT,
        severity VARCHAR(32) NOT NULL,  -- info, low, medium, high, critical
        category VARCHAR(64),  -- injection, xss, auth, config, etc.
        cvss_score DECIMAL(3,1),
        cve_ids JSONB DEFAULT '[]',
        evidence TEXT,
        remediation TEXT,
        status VARCHAR(32) DEFAULT 'open',  -- open, confirmed, false_positive, remediated
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_findings_session ON findings(session_id);
    CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
    CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
    
    -- Saved target configurations
    CREATE TABLE IF NOT EXISTS target_configs (
        id SERIAL PRIMARY KEY,
        config_id VARCHAR(64) UNIQUE NOT NULL,
        name VARCHAR(255) NOT NULL,
        primary_target VARCHAR(255) NOT NULL,
        additional_targets JSONB DEFAULT '[]',
        scope VARCHAR(32) DEFAULT 'full',
        scope_description TEXT,
        excluded_targets JSONB DEFAULT '[]',
        excluded_ports JSONB DEFAULT '[]',
        rules_of_engagement TEXT,
        time_window JSONB DEFAULT '{}',
        credentials JSONB DEFAULT '{}',
        tags JSONB DEFAULT '[]',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    
    
    -- Individual scan targets
    CREATE TABLE IF NOT EXISTS targets (
        id SERIAL PRIMARY KEY,
        target_id VARCHAR(64) UNIQUE NOT NULL,
        value VARCHAR(255) NOT NULL,
        type VARCHAR(32) NOT NULL,
        status VARCHAR(32) DEFAULT 'pending',
        in_scope BOOLEAN DEFAULT FALSE,
        tags JSONB DEFAULT '[]',
        ports JSONB DEFAULT '[]',
        metadata JSONB DEFAULT '{}',
        last_checked TIMESTAMP,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_targets_value ON targets(value);
    CREATE INDEX IF NOT EXISTS idx_targets_in_scope ON targets(in_scope);
    CREATE INDEX IF NOT EXISTS idx_targets_status ON targets(status);
    -- Audit log
    CREATE TABLE IF NOT EXISTS audit_log (
        id SERIAL PRIMARY KEY,
        action VARCHAR(64) NOT NULL,
        entity_type VARCHAR(64),
        entity_id VARCHAR(64),
        details JSONB DEFAULT '{}',
        ip_address VARCHAR(45),
        user_agent TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
    
    -- Function to update updated_at timestamp
    CREATE OR REPLACE FUNCTION update_updated_at_column()
    RETURNS TRIGGER AS $$
    BEGIN
        NEW.updated_at = CURRENT_TIMESTAMP;
        RETURN NEW;
    END;
    $$ language 'plpgsql';
    
    -- Triggers for updated_at
    DROP TRIGGER IF EXISTS update_conversations_updated_at ON conversations;
    CREATE TRIGGER update_conversations_updated_at
        BEFORE UPDATE ON conversations
        FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
    
    DROP TRIGGER IF EXISTS update_prompts_updated_at ON prompts;
    CREATE TRIGGER update_prompts_updated_at
        BEFORE UPDATE ON prompts
        FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
    
    DROP TRIGGER IF EXISTS update_findings_updated_at ON findings;
    CREATE TRIGGER update_findings_updated_at
        BEFORE UPDATE ON findings
        FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
    
    DROP TRIGGER IF EXISTS update_target_configs_updated_at ON target_configs;
    CREATE TRIGGER update_target_configs_updated_at
        BEFORE UPDATE ON target_configs
        FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
    """
    
    with get_cursor() as cursor:
        cursor.execute(schema)
    
    logger.info("Database tables created/verified")


# ==================== CONVERSATION CRUD ====================

class ConversationDB:
    """Database operations for chat conversations."""
    
    @staticmethod
    def create(conversation_id: str, title: str = None, provider: str = 'openai', 
               model: str = None, metadata: dict = None) -> dict:
        """Create a new conversation."""
        with get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO conversations (conversation_id, title, provider, model, metadata)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING *
            """, (conversation_id, title, provider, model, Json(metadata or {})))
            return dict(cursor.fetchone())
    
    @staticmethod
    def get(conversation_id: str) -> Optional[dict]:
        """Get a conversation by ID."""
        with get_cursor() as cursor:
            cursor.execute("SELECT * FROM conversations WHERE conversation_id = %s", (conversation_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    @staticmethod
    def list(limit: int = 50, offset: int = 0) -> List[dict]:
        """List conversations ordered by most recent."""
        with get_cursor() as cursor:
            cursor.execute("""
                SELECT c.*, COUNT(m.id) as message_count
                FROM conversations c
                LEFT JOIN messages m ON c.conversation_id = m.conversation_id
                GROUP BY c.id
                ORDER BY c.updated_at DESC
                LIMIT %s OFFSET %s
            """, (limit, offset))
            return [dict(row) for row in cursor.fetchall()]
    
    @staticmethod
    def update(conversation_id: str, **kwargs) -> Optional[dict]:
        """Update a conversation."""
        allowed_fields = ['title', 'provider', 'model', 'metadata']
        updates = {k: v for k, v in kwargs.items() if k in allowed_fields}
        
        if not updates:
            return None
        
        set_clause = ', '.join(f"{k} = %s" for k in updates.keys())
        values = list(updates.values())
        
        # Handle JSON fields
        values = [Json(v) if isinstance(v, dict) else v for v in values]
        values.append(conversation_id)
        
        with get_cursor() as cursor:
            cursor.execute(f"""
                UPDATE conversations SET {set_clause}
                WHERE conversation_id = %s
                RETURNING *
            """, values)
            row = cursor.fetchone()
            return dict(row) if row else None
    
    @staticmethod
    def delete(conversation_id: str) -> bool:
        """Delete a conversation and its messages."""
        with get_cursor() as cursor:
            cursor.execute("DELETE FROM conversations WHERE conversation_id = %s", (conversation_id,))
            return cursor.rowcount > 0


# ==================== MESSAGE CRUD ====================

class MessageDB:
    """Database operations for chat messages."""
    
    @staticmethod
    def create(conversation_id: str, role: str, content: str, 
               tokens_used: int = None, metadata: dict = None) -> dict:
        """Create a new message."""
        with get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO messages (conversation_id, role, content, tokens_used, metadata)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING *
            """, (conversation_id, role, content, tokens_used, Json(metadata or {})))
            
            # Update conversation updated_at
            cursor.execute("""
                UPDATE conversations SET updated_at = CURRENT_TIMESTAMP
                WHERE conversation_id = %s
            """, (conversation_id,))
            
            return dict(cursor.fetchone())
    
    @staticmethod
    def get_by_conversation(conversation_id: str, limit: int = 100) -> List[dict]:
        """Get all messages for a conversation."""
        with get_cursor() as cursor:
            cursor.execute("""
                SELECT * FROM messages 
                WHERE conversation_id = %s 
                ORDER BY created_at ASC
                LIMIT %s
            """, (conversation_id, limit))
            return [dict(row) for row in cursor.fetchall()]
    
    @staticmethod
    def delete_by_conversation(conversation_id: str) -> int:
        """Delete all messages for a conversation."""
        with get_cursor() as cursor:
            cursor.execute("DELETE FROM messages WHERE conversation_id = %s", (conversation_id,))
            return cursor.rowcount


# ==================== PROMPT CRUD ====================

class PromptDB:
    """Database operations for prompt templates."""
    
    @staticmethod
    def create(prompt_id: str, name: str, category: str, prompt_template: str,
               description: str = None, variables: list = None, tags: list = None,
               difficulty: str = 'intermediate', estimated_time: str = None,
               is_builtin: bool = False) -> dict:
        """Create a new prompt template."""
        with get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO prompts (prompt_id, name, category, description, prompt_template,
                                    variables, tags, difficulty, estimated_time, is_builtin)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
            """, (prompt_id, name, category, description, prompt_template,
                  Json(variables or []), Json(tags or []), difficulty, estimated_time, is_builtin))
            return dict(cursor.fetchone())
    
    @staticmethod
    def get(prompt_id: str) -> Optional[dict]:
        """Get a prompt by ID."""
        with get_cursor() as cursor:
            cursor.execute("SELECT * FROM prompts WHERE prompt_id = %s", (prompt_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    @staticmethod
    def list(category: str = None, favorites_only: bool = False, 
             search: str = None, limit: int = 100) -> List[dict]:
        """List prompts with optional filtering."""
        conditions = []
        params = []
        
        if category:
            conditions.append("category = %s")
            params.append(category)
        
        if favorites_only:
            conditions.append("is_favorite = TRUE")
        
        if search:
            conditions.append("(name ILIKE %s OR description ILIKE %s OR tags::text ILIKE %s)")
            search_pattern = f"%{search}%"
            params.extend([search_pattern, search_pattern, search_pattern])
        
        where_clause = "WHERE " + " AND ".join(conditions) if conditions else ""
        params.append(limit)
        
        with get_cursor() as cursor:
            cursor.execute(f"""
                SELECT * FROM prompts {where_clause}
                ORDER BY is_favorite DESC, name ASC
                LIMIT %s
            """, params)
            return [dict(row) for row in cursor.fetchall()]
    
    @staticmethod
    def update(prompt_id: str, **kwargs) -> Optional[dict]:
        """Update a prompt template."""
        allowed_fields = ['name', 'category', 'description', 'prompt_template', 
                         'variables', 'tags', 'difficulty', 'estimated_time', 'is_favorite']
        updates = {k: v for k, v in kwargs.items() if k in allowed_fields}
        
        if not updates:
            return None
        
        set_clause = ', '.join(f"{k} = %s" for k in updates.keys())
        values = [Json(v) if isinstance(v, (dict, list)) else v for v in updates.values()]
        values.append(prompt_id)
        
        with get_cursor() as cursor:
            cursor.execute(f"""
                UPDATE prompts SET {set_clause}
                WHERE prompt_id = %s
                RETURNING *
            """, values)
            row = cursor.fetchone()
            return dict(row) if row else None
    
    @staticmethod
    def delete(prompt_id: str) -> bool:
        """Delete a prompt (only non-builtin)."""
        with get_cursor() as cursor:
            cursor.execute("""
                DELETE FROM prompts 
                WHERE prompt_id = %s AND is_builtin = FALSE
            """, (prompt_id,))
            return cursor.rowcount > 0
    
    @staticmethod
    def toggle_favorite(prompt_id: str) -> Optional[dict]:
        """Toggle favorite status."""
        with get_cursor() as cursor:
            cursor.execute("""
                UPDATE prompts SET is_favorite = NOT is_favorite
                WHERE prompt_id = %s
                RETURNING *
            """, (prompt_id,))
            row = cursor.fetchone()
            return dict(row) if row else None


# ==================== SESSION CRUD ====================

class SessionDB:
    """Database operations for pentest sessions."""
    
    @staticmethod
    def create(session_id: str, target: str, automation_mode: str = 'human_approval',
               approval_threshold: str = 'medium', playbook_ids: list = None,
               config: dict = None, metadata: dict = None) -> dict:
        """Create a new pentest session."""
        with get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO sessions (session_id, target, automation_mode, approval_threshold,
                                     playbook_ids, config, metadata)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING *
            """, (session_id, target, automation_mode, approval_threshold,
                  Json(playbook_ids or []), Json(config or {}), Json(metadata or {})))
            return dict(cursor.fetchone())
    
    @staticmethod
    def get(session_id: str) -> Optional[dict]:
        """Get a session by ID."""
        with get_cursor() as cursor:
            cursor.execute("SELECT * FROM sessions WHERE session_id = %s", (session_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    @staticmethod
    def list(status: str = None, target: str = None, limit: int = 50) -> List[dict]:
        """List sessions with optional filtering."""
        conditions = []
        params = []
        
        if status:
            conditions.append("status = %s")
            params.append(status)
        
        if target:
            conditions.append("target ILIKE %s")
            params.append(f"%{target}%")
        
        where_clause = "WHERE " + " AND ".join(conditions) if conditions else ""
        params.append(limit)
        
        with get_cursor() as cursor:
            cursor.execute(f"""
                SELECT s.*, 
                       COUNT(DISTINCT e.id) FILTER (WHERE e.event_type = 'finding') as findings_count,
                       COUNT(DISTINCT e.id) as events_count
                FROM sessions s
                LEFT JOIN session_events e ON s.session_id = e.session_id
                {where_clause}
                GROUP BY s.id
                ORDER BY s.created_at DESC
                LIMIT %s
            """, params)
            return [dict(row) for row in cursor.fetchall()]
    
    @staticmethod
    def update_status(session_id: str, status: str) -> Optional[dict]:
        """Update session status."""
        with get_cursor() as cursor:
            extra_fields = ""
            params = [status]
            
            if status == 'running':
                extra_fields = ", started_at = CURRENT_TIMESTAMP"
            elif status in ('completed', 'failed', 'stopped'):
                extra_fields = ", completed_at = CURRENT_TIMESTAMP"
            
            params.append(session_id)
            cursor.execute(f"""
                UPDATE sessions SET status = %s {extra_fields}
                WHERE session_id = %s
                RETURNING *
            """, params)
            row = cursor.fetchone()
            return dict(row) if row else None


# ==================== SESSION EVENT CRUD ====================

class SessionEventDB:
    """Database operations for session events."""
    
    @staticmethod
    def create(session_id: str, event_type: str, title: str = None,
               description: str = None, severity: str = None, command: str = None,
               output: str = None, metadata: dict = None) -> dict:
        """Create a new session event."""
        with get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO session_events (session_id, event_type, title, description,
                                           severity, command, output, metadata)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
            """, (session_id, event_type, title, description, severity, 
                  command, output, Json(metadata or {})))
            return dict(cursor.fetchone())
    
    @staticmethod
    def get_by_session(session_id: str, event_type: str = None, 
                       limit: int = 200) -> List[dict]:
        """Get events for a session."""
        conditions = ["session_id = %s"]
        params = [session_id]
        
        if event_type:
            conditions.append("event_type = %s")
            params.append(event_type)
        
        params.append(limit)
        where_clause = " AND ".join(conditions)
        
        with get_cursor() as cursor:
            cursor.execute(f"""
                SELECT * FROM session_events 
                WHERE {where_clause}
                ORDER BY created_at ASC
                LIMIT %s
            """, params)
            return [dict(row) for row in cursor.fetchall()]


# ==================== FINDING CRUD ====================

class FindingDB:
    """Database operations for vulnerability findings."""
    
    @staticmethod
    def create(finding_id: str, title: str, severity: str, target: str = None,
               session_id: str = None, description: str = None, category: str = None,
               cvss_score: float = None, cve_ids: list = None, evidence: str = None,
               remediation: str = None) -> dict:
        """Create a new finding."""
        with get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO findings (finding_id, session_id, target, title, description,
                                     severity, category, cvss_score, cve_ids, evidence, remediation)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
            """, (finding_id, session_id, target, title, description, severity,
                  category, cvss_score, Json(cve_ids or []), evidence, remediation))
            return dict(cursor.fetchone())
    
    @staticmethod
    def get(finding_id: str) -> Optional[dict]:
        """Get a finding by ID."""
        with get_cursor() as cursor:
            cursor.execute("SELECT * FROM findings WHERE finding_id = %s", (finding_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    @staticmethod
    def list(session_id: str = None, severity: str = None, 
             status: str = None, limit: int = 100) -> List[dict]:
        """List findings with optional filtering."""
        conditions = []
        params = []
        
        if session_id:
            conditions.append("session_id = %s")
            params.append(session_id)
        
        if severity:
            conditions.append("severity = %s")
            params.append(severity)
        
        if status:
            conditions.append("status = %s")
            params.append(status)
        
        where_clause = "WHERE " + " AND ".join(conditions) if conditions else ""
        params.append(limit)
        
        with get_cursor() as cursor:
            cursor.execute(f"""
                SELECT * FROM findings {where_clause}
                ORDER BY 
                    CASE severity
                        WHEN 'critical' THEN 1
                        WHEN 'high' THEN 2
                        WHEN 'medium' THEN 3
                        WHEN 'low' THEN 4
                        ELSE 5
                    END,
                    created_at DESC
                LIMIT %s
            """, params)
            return [dict(row) for row in cursor.fetchall()]
    
    @staticmethod
    def update_status(finding_id: str, status: str) -> Optional[dict]:
        """Update finding status."""
        with get_cursor() as cursor:
            cursor.execute("""
                UPDATE findings SET status = %s
                WHERE finding_id = %s
                RETURNING *
            """, (status, finding_id))
            row = cursor.fetchone()
            return dict(row) if row else None


# ==================== TARGET CONFIG CRUD ====================

class TargetConfigDB:
    """Database operations for saved target configurations."""
    
    @staticmethod
    def create(config_id: str, name: str, primary_target: str,
               additional_targets: list = None, scope: str = 'full',
               scope_description: str = None, excluded_targets: list = None,
               excluded_ports: list = None, rules_of_engagement: str = None,
               time_window: dict = None, credentials: dict = None,
               tags: list = None) -> dict:
        """Create a new target configuration."""
        with get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO target_configs (config_id, name, primary_target, additional_targets,
                                           scope, scope_description, excluded_targets, excluded_ports,
                                           rules_of_engagement, time_window, credentials, tags)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
            """, (config_id, name, primary_target, Json(additional_targets or []),
                  scope, scope_description, Json(excluded_targets or []), Json(excluded_ports or []),
                  rules_of_engagement, Json(time_window or {}), Json(credentials or {}), Json(tags or [])))
            return dict(cursor.fetchone())
    
    @staticmethod
    def list(limit: int = 50) -> List[dict]:
        """List all saved configurations."""
        with get_cursor() as cursor:
            cursor.execute("""
                SELECT * FROM target_configs
                ORDER BY updated_at DESC
                LIMIT %s
            """, (limit,))
            return [dict(row) for row in cursor.fetchall()]
    
    @staticmethod
    def delete(config_id: str) -> bool:
        """Delete a configuration."""
        with get_cursor() as cursor:
            cursor.execute("DELETE FROM target_configs WHERE config_id = %s", (config_id,))
            return cursor.rowcount > 0




# ==================== TARGETS ====================

class TargetDB:
    """Database operations for individual scan targets."""
    
    @staticmethod
    def create(target_id: str, value: str, target_type: str, 
               status: str = 'pending', in_scope: bool = False,
               tags: list = None, ports: list = None, 
               metadata: dict = None) -> dict:
        """Create a new target."""
        with get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO targets (target_id, value, type, status, in_scope, tags, ports, metadata)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (target_id) DO UPDATE SET
                    value = EXCLUDED.value,
                    type = EXCLUDED.type,
                    status = EXCLUDED.status,
                    in_scope = EXCLUDED.in_scope,
                    tags = EXCLUDED.tags,
                    ports = EXCLUDED.ports,
                    metadata = EXCLUDED.metadata,
                    updated_at = CURRENT_TIMESTAMP
                RETURNING *
            """, (target_id, value, target_type, status, in_scope, 
                  Json(tags or []), Json(ports or []), Json(metadata or {})))
            return dict(cursor.fetchone())
    
    @staticmethod
    def get(target_id: str) -> Optional[dict]:
        """Get a target by ID."""
        with get_cursor() as cursor:
            cursor.execute("SELECT * FROM targets WHERE target_id = %s", (target_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    @staticmethod
    def get_by_value(value: str) -> Optional[dict]:
        """Get a target by its value (IP/domain/URL)."""
        with get_cursor() as cursor:
            cursor.execute("SELECT * FROM targets WHERE value = %s", (value,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    @staticmethod
    def list(in_scope: bool = None, status: str = None, 
             target_type: str = None, limit: int = 100) -> List[dict]:
        """List targets with optional filters."""
        conditions = []
        params = []
        
        if in_scope is not None:
            conditions.append("in_scope = %s")
            params.append(in_scope)
        if status:
            conditions.append("status = %s")
            params.append(status)
        if target_type:
            conditions.append("type = %s")
            params.append(target_type)
        
        where_clause = " AND ".join(conditions) if conditions else "1=1"
        params.append(limit)
        
        with get_cursor() as cursor:
            cursor.execute(f"""
                SELECT * FROM targets
                WHERE {where_clause}
                ORDER BY in_scope DESC, updated_at DESC
                LIMIT %s
            """, params)
            return [dict(row) for row in cursor.fetchall()]
    
    @staticmethod
    def update(target_id: str, **kwargs) -> Optional[dict]:
        """Update a target. Accepts: status, in_scope, tags, ports, metadata, last_checked."""
        allowed = {'status', 'in_scope', 'tags', 'ports', 'metadata', 'last_checked'}
        updates = {k: v for k, v in kwargs.items() if k in allowed}
        
        if not updates:
            return TargetDB.get(target_id)
        
        set_clauses = []
        params = []
        for key, value in updates.items():
            set_clauses.append(f"{key} = %s")
            if key in ('tags', 'ports', 'metadata'):
                params.append(Json(value))
            else:
                params.append(value)
        
        params.append(target_id)
        
        with get_cursor() as cursor:
            cursor.execute(f"""
                UPDATE targets 
                SET {', '.join(set_clauses)}, updated_at = CURRENT_TIMESTAMP
                WHERE target_id = %s
                RETURNING *
            """, params)
            row = cursor.fetchone()
            return dict(row) if row else None
    
    @staticmethod
    def delete(target_id: str) -> bool:
        """Delete a target."""
        with get_cursor() as cursor:
            cursor.execute("DELETE FROM targets WHERE target_id = %s", (target_id,))
            return cursor.rowcount > 0
    
    @staticmethod
    def bulk_create(targets: List[dict]) -> List[dict]:
        """Bulk create/upsert targets."""
        results = []
        for t in targets:
            result = TargetDB.create(
                target_id=t.get('target_id') or t.get('id'),
                value=t['value'],
                target_type=t['type'],
                status=t.get('status', 'pending'),
                in_scope=t.get('in_scope', t.get('inScope', False)),
                tags=t.get('tags', []),
                ports=t.get('ports', []),
                metadata=t.get('metadata', {})
            )
            results.append(result)
        return results
    
    @staticmethod
    def bulk_delete(target_ids: List[str]) -> int:
        """Bulk delete targets by IDs."""
        if not target_ids:
            return 0
        with get_cursor() as cursor:
            cursor.execute(
                "DELETE FROM targets WHERE target_id = ANY(%s)",
                (target_ids,)
            )
            return cursor.rowcount
    
    @staticmethod
    def clear_all() -> int:
        """Delete all targets. Use with caution!"""
        with get_cursor() as cursor:
            cursor.execute("DELETE FROM targets")
            return cursor.rowcount


# ==================== AUDIT LOG ====================

class AuditLogDB:
    """Database operations for audit logging."""
    
    @staticmethod
    def log(action: str, entity_type: str = None, entity_id: str = None,
            details: dict = None, ip_address: str = None, user_agent: str = None) -> dict:
        """Create an audit log entry."""
        with get_cursor() as cursor:
            cursor.execute("""
                INSERT INTO audit_log (action, entity_type, entity_id, details, ip_address, user_agent)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING *
            """, (action, entity_type, entity_id, Json(details or {}), ip_address, user_agent))
            return dict(cursor.fetchone())
    
    @staticmethod
    def query(action: str = None, entity_type: str = None, 
              since: datetime = None, limit: int = 100) -> List[dict]:
        """Query audit logs."""
        conditions = []
        params = []
        
        if action:
            conditions.append("action = %s")
            params.append(action)
        
        if entity_type:
            conditions.append("entity_type = %s")
            params.append(entity_type)
        
        if since:
            conditions.append("created_at >= %s")
            params.append(since)
        
        where_clause = "WHERE " + " AND ".join(conditions) if conditions else ""
        params.append(limit)
        
        with get_cursor() as cursor:
            cursor.execute(f"""
                SELECT * FROM audit_log {where_clause}
                ORDER BY created_at DESC
                LIMIT %s
            """, params)
            return [dict(row) for row in cursor.fetchall()]


# ==================== UTILITY FUNCTIONS ====================

def get_stats() -> dict:
    """Get database statistics."""
    with get_cursor() as cursor:
        stats = {}
        
        cursor.execute("SELECT COUNT(*) FROM conversations")
        stats['conversations'] = cursor.fetchone()['count']
        
        cursor.execute("SELECT COUNT(*) FROM messages")
        stats['messages'] = cursor.fetchone()['count']
        
        cursor.execute("SELECT COUNT(*) FROM prompts")
        stats['prompts'] = cursor.fetchone()['count']
        
        cursor.execute("SELECT COUNT(*) FROM sessions")
        stats['sessions'] = cursor.fetchone()['count']
        
        cursor.execute("SELECT COUNT(*) FROM findings")
        stats['findings'] = cursor.fetchone()['count']
        
        cursor.execute("""
            SELECT severity, COUNT(*) as count 
            FROM findings 
            WHERE status = 'open'
            GROUP BY severity
        """)
        stats['findings_by_severity'] = {row['severity']: row['count'] for row in cursor.fetchall()}
        
        return stats


# ==================== INITIALIZATION ====================

if __name__ == '__main__':
    # Test database connection
    logging.basicConfig(level=logging.INFO)
    
    print("Testing database connection...")
    if init_db():
        print("✅ Database initialized successfully!")
        
        stats = get_stats()
        print(f"\nDatabase stats:")
        for key, value in stats.items():
            print(f"  {key}: {value}")
    else:
        print("❌ Database initialization failed")
