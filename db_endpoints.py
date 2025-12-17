#!/usr/bin/env python3
"""
Database API Endpoints for MCP-Kali-Server
Flask blueprint providing REST API for database operations.

Add to kali_server_v4.py:
    from db_endpoints import db_blueprint, init_database
    app.register_blueprint(db_blueprint, url_prefix='/api/db')
    init_database()  # Call in startup
"""

import uuid
import logging
from functools import wraps
from flask import Blueprint, request, jsonify, g

logger = logging.getLogger(__name__)

# Create blueprint
db_blueprint = Blueprint('database', __name__)

# Database module (imported lazily)
db = None
DB_AVAILABLE = False


def init_database():
    """Initialize database connection. Call this at server startup."""
    global db, DB_AVAILABLE
    try:
        import database as db_module
        db = db_module
        if db.init_db():
            DB_AVAILABLE = True
            logger.info("Database initialized successfully")
            return True
        else:
            logger.warning("Database initialization failed")
            return False
    except ImportError as e:
        logger.warning(f"Database module not available: {e}")
        return False
    except Exception as e:
        logger.error(f"Database initialization error: {e}")
        return False


def require_db(f):
    """Decorator to check database availability."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not DB_AVAILABLE:
            return jsonify({'error': 'Database not available'}), 503
        return f(*args, **kwargs)
    return decorated


def generate_id():
    """Generate a unique ID."""
    return str(uuid.uuid4())[:8]


# ==================== HEALTH CHECK ====================

@db_blueprint.route('/health', methods=['GET'])
def db_health():
    """Check database health and get stats."""
    if not DB_AVAILABLE:
        return jsonify({
            'status': 'unavailable',
            'message': 'Database not connected'
        }), 503
    
    try:
        stats = db.get_stats()
        return jsonify({
            'status': 'healthy',
            'stats': stats
        })
    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': str(e)
        }), 500


# ==================== CONVERSATIONS ====================

@db_blueprint.route('/conversations', methods=['GET'])
@require_db
def list_conversations():
    """List all conversations."""
    limit = request.args.get('limit', 50, type=int)
    offset = request.args.get('offset', 0, type=int)
    
    conversations = db.ConversationDB.list(limit=limit, offset=offset)
    return jsonify({
        'success': True,
        'conversations': conversations,
        'count': len(conversations)
    })


@db_blueprint.route('/conversations', methods=['POST'])
@require_db
def create_conversation():
    """Create a new conversation."""
    data = request.json or {}
    
    conversation_id = data.get('conversation_id', generate_id())
    
    try:
        conversation = db.ConversationDB.create(
            conversation_id=conversation_id,
            title=data.get('title'),
            provider=data.get('provider', 'openai'),
            model=data.get('model'),
            metadata=data.get('metadata', {})
        )
        return jsonify({
            'success': True,
            'conversation': conversation
        }), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@db_blueprint.route('/conversations/<conversation_id>', methods=['GET'])
@require_db
def get_conversation(conversation_id):
    """Get a conversation with its messages."""
    conversation = db.ConversationDB.get(conversation_id)
    if not conversation:
        return jsonify({'error': 'Conversation not found'}), 404
    
    messages = db.MessageDB.get_by_conversation(conversation_id)
    conversation['messages'] = messages
    
    return jsonify({
        'success': True,
        'conversation': conversation
    })


@db_blueprint.route('/conversations/<conversation_id>', methods=['DELETE'])
@require_db
def delete_conversation(conversation_id):
    """Delete a conversation and its messages."""
    if db.ConversationDB.delete(conversation_id):
        return jsonify({'success': True})
    return jsonify({'error': 'Conversation not found'}), 404


# ==================== MESSAGES ====================

@db_blueprint.route('/conversations/<conversation_id>/messages', methods=['POST'])
@require_db
def add_message(conversation_id):
    """Add a message to a conversation."""
    data = request.json or {}
    
    if not data.get('role') or not data.get('content'):
        return jsonify({'error': 'role and content are required'}), 400
    
    # Create conversation if it doesn't exist
    if not db.ConversationDB.get(conversation_id):
        db.ConversationDB.create(conversation_id=conversation_id)
    
    message = db.MessageDB.create(
        conversation_id=conversation_id,
        role=data['role'],
        content=data['content'],
        tokens_used=data.get('tokens_used'),
        metadata=data.get('metadata', {})
    )
    
    return jsonify({
        'success': True,
        'message': message
    }), 201


@db_blueprint.route('/conversations/<conversation_id>/messages', methods=['GET'])
@require_db
def get_messages(conversation_id):
    """Get all messages for a conversation."""
    limit = request.args.get('limit', 100, type=int)
    messages = db.MessageDB.get_by_conversation(conversation_id, limit=limit)
    
    return jsonify({
        'success': True,
        'messages': messages,
        'count': len(messages)
    })


# ==================== PROMPTS ====================

@db_blueprint.route('/prompts', methods=['GET'])
@require_db
def list_prompts():
    """List prompts with optional filtering."""
    category = request.args.get('category')
    favorites = request.args.get('favorites', 'false').lower() == 'true'
    search = request.args.get('search')
    limit = request.args.get('limit', 100, type=int)
    
    prompts = db.PromptDB.list(
        category=category,
        favorites_only=favorites,
        search=search,
        limit=limit
    )
    
    return jsonify({
        'success': True,
        'prompts': prompts,
        'count': len(prompts)
    })


@db_blueprint.route('/prompts', methods=['POST'])
@require_db
def create_prompt():
    """Create a new prompt template."""
    data = request.json or {}
    
    required = ['name', 'category', 'prompt_template']
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({'error': f'Missing required fields: {missing}'}), 400
    
    prompt_id = data.get('prompt_id', f"custom_{generate_id()}")
    
    try:
        prompt = db.PromptDB.create(
            prompt_id=prompt_id,
            name=data['name'],
            category=data['category'],
            prompt_template=data['prompt_template'],
            description=data.get('description'),
            variables=data.get('variables', []),
            tags=data.get('tags', []),
            difficulty=data.get('difficulty', 'intermediate'),
            estimated_time=data.get('estimated_time'),
            is_builtin=False
        )
        return jsonify({
            'success': True,
            'prompt': prompt
        }), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@db_blueprint.route('/prompts/<prompt_id>', methods=['GET'])
@require_db
def get_prompt(prompt_id):
    """Get a prompt by ID."""
    prompt = db.PromptDB.get(prompt_id)
    if not prompt:
        return jsonify({'error': 'Prompt not found'}), 404
    
    return jsonify({
        'success': True,
        'prompt': prompt
    })


@db_blueprint.route('/prompts/<prompt_id>', methods=['PUT'])
@require_db
def update_prompt(prompt_id):
    """Update a prompt template."""
    data = request.json or {}
    
    prompt = db.PromptDB.update(prompt_id, **data)
    if not prompt:
        return jsonify({'error': 'Prompt not found or no valid updates'}), 404
    
    return jsonify({
        'success': True,
        'prompt': prompt
    })


@db_blueprint.route('/prompts/<prompt_id>', methods=['DELETE'])
@require_db
def delete_prompt(prompt_id):
    """Delete a custom prompt (builtin prompts cannot be deleted)."""
    if db.PromptDB.delete(prompt_id):
        return jsonify({'success': True})
    return jsonify({'error': 'Prompt not found or is a builtin prompt'}), 404


@db_blueprint.route('/prompts/<prompt_id>/favorite', methods=['POST'])
@require_db
def toggle_favorite(prompt_id):
    """Toggle favorite status of a prompt."""
    prompt = db.PromptDB.toggle_favorite(prompt_id)
    if not prompt:
        return jsonify({'error': 'Prompt not found'}), 404
    
    return jsonify({
        'success': True,
        'prompt': prompt
    })


# ==================== SESSIONS ====================

@db_blueprint.route('/sessions', methods=['GET'])
@require_db
def list_sessions():
    """List pentest sessions."""
    status = request.args.get('status')
    target = request.args.get('target')
    limit = request.args.get('limit', 50, type=int)
    
    sessions = db.SessionDB.list(status=status, target=target, limit=limit)
    
    return jsonify({
        'success': True,
        'sessions': sessions,
        'count': len(sessions)
    })


@db_blueprint.route('/sessions', methods=['POST'])
@require_db
def create_session_record():
    """Create a session record in the database."""
    data = request.json or {}
    
    if not data.get('session_id') or not data.get('target'):
        return jsonify({'error': 'session_id and target are required'}), 400
    
    try:
        session = db.SessionDB.create(
            session_id=data['session_id'],
            target=data['target'],
            automation_mode=data.get('automation_mode', 'human_approval'),
            approval_threshold=data.get('approval_threshold', 'medium'),
            playbook_ids=data.get('playbook_ids', []),
            config=data.get('config', {}),
            metadata=data.get('metadata', {})
        )
        return jsonify({
            'success': True,
            'session': session
        }), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@db_blueprint.route('/sessions/<session_id>', methods=['GET'])
@require_db
def get_session_record(session_id):
    """Get a session with its events."""
    session = db.SessionDB.get(session_id)
    if not session:
        return jsonify({'error': 'Session not found'}), 404
    
    # Get events
    events = db.SessionEventDB.get_by_session(session_id)
    session['events'] = events
    
    # Get findings
    findings = db.FindingDB.list(session_id=session_id)
    session['findings'] = findings
    
    return jsonify({
        'success': True,
        'session': session
    })


@db_blueprint.route('/sessions/<session_id>/status', methods=['PUT'])
@require_db
def update_session_status(session_id):
    """Update session status."""
    data = request.json or {}
    status = data.get('status')
    
    if not status:
        return jsonify({'error': 'status is required'}), 400
    
    session = db.SessionDB.update_status(session_id, status)
    if not session:
        return jsonify({'error': 'Session not found'}), 404
    
    return jsonify({
        'success': True,
        'session': session
    })


# ==================== SESSION EVENTS ====================

@db_blueprint.route('/sessions/<session_id>/events', methods=['POST'])
@require_db
def add_session_event(session_id):
    """Add an event to a session."""
    data = request.json or {}
    
    if not data.get('event_type'):
        return jsonify({'error': 'event_type is required'}), 400
    
    event = db.SessionEventDB.create(
        session_id=session_id,
        event_type=data['event_type'],
        title=data.get('title'),
        description=data.get('description'),
        severity=data.get('severity'),
        command=data.get('command'),
        output=data.get('output'),
        metadata=data.get('metadata', {})
    )
    
    return jsonify({
        'success': True,
        'event': event
    }), 201


@db_blueprint.route('/sessions/<session_id>/events', methods=['GET'])
@require_db
def get_session_events(session_id):
    """Get events for a session."""
    event_type = request.args.get('type')
    limit = request.args.get('limit', 200, type=int)
    
    events = db.SessionEventDB.get_by_session(
        session_id, 
        event_type=event_type,
        limit=limit
    )
    
    return jsonify({
        'success': True,
        'events': events,
        'count': len(events)
    })


# ==================== FINDINGS ====================

@db_blueprint.route('/findings', methods=['GET'])
@require_db
def list_findings():
    """List vulnerability findings."""
    session_id = request.args.get('session_id')
    severity = request.args.get('severity')
    status = request.args.get('status')
    limit = request.args.get('limit', 100, type=int)
    
    findings = db.FindingDB.list(
        session_id=session_id,
        severity=severity,
        status=status,
        limit=limit
    )
    
    return jsonify({
        'success': True,
        'findings': findings,
        'count': len(findings)
    })


@db_blueprint.route('/findings', methods=['POST'])
@require_db
def create_finding():
    """Create a new finding."""
    data = request.json or {}
    
    required = ['title', 'severity']
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({'error': f'Missing required fields: {missing}'}), 400
    
    finding_id = data.get('finding_id', f"finding_{generate_id()}")
    
    try:
        finding = db.FindingDB.create(
            finding_id=finding_id,
            title=data['title'],
            severity=data['severity'],
            target=data.get('target'),
            session_id=data.get('session_id'),
            description=data.get('description'),
            category=data.get('category'),
            cvss_score=data.get('cvss_score'),
            cve_ids=data.get('cve_ids', []),
            evidence=data.get('evidence'),
            remediation=data.get('remediation')
        )
        return jsonify({
            'success': True,
            'finding': finding
        }), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@db_blueprint.route('/findings/<finding_id>', methods=['GET'])
@require_db
def get_finding(finding_id):
    """Get a finding by ID."""
    finding = db.FindingDB.get(finding_id)
    if not finding:
        return jsonify({'error': 'Finding not found'}), 404
    
    return jsonify({
        'success': True,
        'finding': finding
    })


@db_blueprint.route('/findings/<finding_id>/status', methods=['PUT'])
@require_db
def update_finding_status(finding_id):
    """Update finding status."""
    data = request.json or {}
    status = data.get('status')
    
    if not status:
        return jsonify({'error': 'status is required'}), 400
    
    if status not in ('open', 'confirmed', 'false_positive', 'remediated'):
        return jsonify({'error': 'Invalid status'}), 400
    
    finding = db.FindingDB.update_status(finding_id, status)
    if not finding:
        return jsonify({'error': 'Finding not found'}), 404
    
    return jsonify({
        'success': True,
        'finding': finding
    })


# ==================== TARGET CONFIGS ====================

@db_blueprint.route('/configs', methods=['GET'])
@require_db
def list_configs():
    """List saved target configurations."""
    limit = request.args.get('limit', 50, type=int)
    configs = db.TargetConfigDB.list(limit=limit)
    
    return jsonify({
        'success': True,
        'configs': configs,
        'count': len(configs)
    })


@db_blueprint.route('/configs', methods=['POST'])
@require_db
def create_config():
    """Create a saved target configuration."""
    data = request.json or {}
    
    required = ['name', 'primary_target']
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({'error': f'Missing required fields: {missing}'}), 400
    
    config_id = data.get('config_id', f"config_{generate_id()}")
    
    try:
        config = db.TargetConfigDB.create(
            config_id=config_id,
            name=data['name'],
            primary_target=data['primary_target'],
            additional_targets=data.get('additional_targets', []),
            scope=data.get('scope', 'full'),
            scope_description=data.get('scope_description'),
            excluded_targets=data.get('excluded_targets', []),
            excluded_ports=data.get('excluded_ports', []),
            rules_of_engagement=data.get('rules_of_engagement'),
            time_window=data.get('time_window', {}),
            credentials=data.get('credentials', {}),
            tags=data.get('tags', [])
        )
        return jsonify({
            'success': True,
            'config': config
        }), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@db_blueprint.route('/configs/<config_id>', methods=['DELETE'])
@require_db
def delete_config(config_id):
    """Delete a saved configuration."""
    if db.TargetConfigDB.delete(config_id):
        return jsonify({'success': True})
    return jsonify({'error': 'Configuration not found'}), 404




# ==================== TARGETS ====================

@db_blueprint.route('/targets', methods=['GET'])
@require_db
def list_targets():
    """List all targets with optional filters."""
    in_scope = request.args.get('in_scope')
    if in_scope is not None:
        in_scope = in_scope.lower() == 'true'
    status = request.args.get('status')
    target_type = request.args.get('type')
    limit = request.args.get('limit', 100, type=int)
    
    targets = db.TargetDB.list(
        in_scope=in_scope,
        status=status,
        target_type=target_type,
        limit=limit
    )
    
    return jsonify({
        'success': True,
        'targets': targets,
        'count': len(targets)
    })


@db_blueprint.route('/targets', methods=['POST'])
@require_db
def create_target():
    """Create a new target."""
    data = request.json or {}
    
    if not data.get('value'):
        return jsonify({'error': 'value is required'}), 400
    if not data.get('type'):
        return jsonify({'error': 'type is required'}), 400
    
    target_id = data.get('target_id') or data.get('id') or f"tgt_{generate_id()}"
    
    try:
        target = db.TargetDB.create(
            target_id=target_id,
            value=data['value'],
            target_type=data['type'],
            status=data.get('status', 'pending'),
            in_scope=data.get('in_scope', data.get('inScope', False)),
            tags=data.get('tags', []),
            ports=data.get('ports', []),
            metadata=data.get('metadata', {})
        )
        return jsonify({
            'success': True,
            'target': target
        }), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@db_blueprint.route('/targets/<target_id>', methods=['GET'])
@require_db
def get_target(target_id):
    """Get a single target by ID."""
    target = db.TargetDB.get(target_id)
    if not target:
        return jsonify({'error': 'Target not found'}), 404
    return jsonify({
        'success': True,
        'target': target
    })


@db_blueprint.route('/targets/<target_id>', methods=['PUT'])
@require_db
def update_target(target_id):
    """Update a target."""
    data = request.json or {}
    
    # Map frontend camelCase to backend snake_case
    update_data = {}
    if 'status' in data:
        update_data['status'] = data['status']
    if 'in_scope' in data or 'inScope' in data:
        update_data['in_scope'] = data.get('in_scope', data.get('inScope'))
    if 'tags' in data:
        update_data['tags'] = data['tags']
    if 'ports' in data:
        update_data['ports'] = data['ports']
    if 'metadata' in data:
        update_data['metadata'] = data['metadata']
    if 'last_checked' in data or 'lastChecked' in data:
        update_data['last_checked'] = data.get('last_checked', data.get('lastChecked'))
    
    target = db.TargetDB.update(target_id, **update_data)
    if not target:
        return jsonify({'error': 'Target not found'}), 404
    
    return jsonify({
        'success': True,
        'target': target
    })


@db_blueprint.route('/targets/<target_id>', methods=['DELETE'])
@require_db
def delete_target(target_id):
    """Delete a target."""
    if db.TargetDB.delete(target_id):
        return jsonify({'success': True})
    return jsonify({'error': 'Target not found'}), 404


@db_blueprint.route('/targets/bulk', methods=['POST'])
@require_db
def bulk_create_targets():
    """Bulk create/import targets."""
    data = request.json or {}
    targets = data.get('targets', [])
    
    if not targets:
        return jsonify({'error': 'targets array is required'}), 400
    
    try:
        results = db.TargetDB.bulk_create(targets)
        return jsonify({
            'success': True,
            'targets': results,
            'count': len(results)
        }), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 400


@db_blueprint.route('/targets/bulk', methods=['DELETE'])
@require_db
def bulk_delete_targets():
    """Bulk delete targets."""
    data = request.json or {}
    target_ids = data.get('target_ids', [])
    
    if not target_ids:
        return jsonify({'error': 'target_ids array is required'}), 400
    
    deleted = db.TargetDB.bulk_delete(target_ids)
    return jsonify({
        'success': True,
        'deleted': deleted
    })


@db_blueprint.route('/targets/clear', methods=['DELETE'])
@require_db
def clear_all_targets():
    """Clear all targets. Requires confirmation."""
    data = request.json or {}
    if not data.get('confirm') == True:
        return jsonify({'error': 'Must send confirm: true to clear all targets'}), 400
    
    deleted = db.TargetDB.clear_all()
    return jsonify({
        'success': True,
        'deleted': deleted
    })


# ==================== AUDIT LOG ====================

@db_blueprint.route('/audit', methods=['GET'])
@require_db
def query_audit_log():
    """Query audit log entries."""
    action = request.args.get('action')
    entity_type = request.args.get('entity_type')
    limit = request.args.get('limit', 100, type=int)
    
    logs = db.AuditLogDB.query(
        action=action,
        entity_type=entity_type,
        limit=limit
    )
    
    return jsonify({
        'success': True,
        'logs': logs,
        'count': len(logs)
    })
