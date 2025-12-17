#!/usr/bin/env python3

"""
Security Module for Kali MCP Server
Handles authentication, authorization, and security decorators
"""

import logging
from functools import wraps
from flask import request, jsonify
from typing import Callable
from config import config

logger = logging.getLogger(__name__)


class AuthenticationError(Exception):
    """Custom exception for authentication failures"""
    pass


class AuthorizationError(Exception):
    """Custom exception for authorization failures"""
    pass


def require_api_key(f: Callable) -> Callable:
    """
    Decorator to require API key authentication.
    
    Checks for API key in:
    1. X-API-Key header
    2. Authorization header (Bearer token)
    3. api_key query parameter (less secure, discouraged)
    
    Args:
        f: Function to decorate
        
    Returns:
        Decorated function
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Skip auth if not required
        if not config.REQUIRE_AUTH:
            return f(*args, **kwargs)
        
        # Check various locations for API key
        api_key = None
        
        # 1. Check X-API-Key header (preferred)
        api_key = request.headers.get('X-API-Key')
        
        # 2. Check Authorization header
        if not api_key:
            auth_header = request.headers.get('Authorization')
            if auth_header and auth_header.startswith('Bearer '):
                api_key = auth_header[7:]  # Remove 'Bearer ' prefix
        
        # 3. Check query parameter (discouraged but supported)
        if not api_key:
            api_key = request.args.get('api_key')
            if api_key:
                logger.warning("API key passed in query parameter - this is insecure!")
        
        # Validate API key
        if not api_key:
            logger.warning(f"Authentication failed - No API key provided from {request.remote_addr}")
            return jsonify({
                "error": "Authentication required",
                "message": "Please provide API key in X-API-Key header"
            }), 401
        
        if api_key != config.API_KEY:
            logger.warning(f"Authentication failed - Invalid API key from {request.remote_addr}")
            return jsonify({
                "error": "Invalid API key",
                "message": "The provided API key is invalid"
            }), 401
        
        logger.debug(f"Authentication successful from {request.remote_addr}")
        return f(*args, **kwargs)
    
    return decorated_function


def log_request(f: Callable) -> Callable:
    """
    Decorator to log API requests.
    
    Args:
        f: Function to decorate
        
    Returns:
        Decorated function
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        logger.info(f"Request: {request.method} {request.path} from {request.remote_addr}")
        
        # Log request body for POST/PUT (but sanitize sensitive data)
        if request.method in ['POST', 'PUT'] and request.is_json:
            data = request.get_json()
            # Remove sensitive fields
            safe_data = {k: v for k, v in data.items() if k not in ['password', 'api_key', 'token']}
            logger.debug(f"Request body: {safe_data}")
        
        result = f(*args, **kwargs)
        
        # Log response status
        if isinstance(result, tuple):
            status_code = result[1] if len(result) > 1 else 200
        else:
            status_code = 200
        
        logger.info(f"Response: {request.method} {request.path} - Status {status_code}")
        
        return result
    
    return decorated_function


def require_local_access(f: Callable) -> Callable:
    """
    Decorator to restrict access to localhost only.
    Useful for sensitive administrative endpoints.
    
    Args:
        f: Function to decorate
        
    Returns:
        Decorated function
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        remote_addr = request.remote_addr
        
        # Allow localhost access
        if remote_addr in ['127.0.0.1', 'localhost', '::1']:
            return f(*args, **kwargs)
        
        # Check if forwarded from localhost (behind proxy)
        forwarded_for = request.headers.get('X-Forwarded-For')
        if forwarded_for and forwarded_for.split(',')[0].strip() in ['127.0.0.1', 'localhost']:
            return f(*args, **kwargs)
        
        logger.warning(f"Access denied to {request.path} from {remote_addr} - Local access only")
        return jsonify({
            "error": "Access denied",
            "message": "This endpoint is only accessible from localhost"
        }), 403
    
    return decorated_function


def validate_content_type(content_type: str = 'application/json'):
    """
    Decorator to validate request content type.
    
    Args:
        content_type: Expected content type
        
    Returns:
        Decorator function
    """
    def decorator(f: Callable) -> Callable:
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if request.method in ['POST', 'PUT', 'PATCH']:
                if not request.is_json and content_type == 'application/json':
                    return jsonify({
                        "error": "Invalid content type",
                        "message": f"Expected {content_type}"
                    }), 415
            
            return f(*args, **kwargs)
        
        return decorated_function
    return decorator


def sanitize_error_message(message: str) -> str:
    """
    Sanitize error messages to prevent information disclosure.
    
    Args:
        message: Original error message
        
    Returns:
        Sanitized error message
    """
    # Remove file paths
    import re
    message = re.sub(r'/[/\w.-]+', '[PATH]', message)
    
    # Remove IP addresses
    message = re.sub(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', '[IP]', message)
    
    # Remove potential stack traces
    if 'Traceback' in message or 'File "' in message:
        message = "Internal server error occurred"
    
    return message


class SecurityHeaders:
    """Middleware to add security headers to responses"""
    
    def __init__(self, app):
        self.app = app
        app.after_request(self.add_security_headers)
    
    @staticmethod
    def add_security_headers(response):
        """Add security headers to response"""
        # Prevent clickjacking
        response.headers['X-Frame-Options'] = 'DENY'
        
        # Prevent MIME sniffing
        response.headers['X-Content-Type-Options'] = 'nosniff'
        
        # Enable XSS protection
        response.headers['X-XSS-Protection'] = '1; mode=block'
        
        # Strict transport security (if using HTTPS)
        # response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        
        # Content Security Policy
        response.headers['Content-Security-Policy'] = "default-src 'self'"
        
        # Referrer policy
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        
        # Remove server header
        response.headers.pop('Server', None)
        
        return response


if __name__ == "__main__":
    print("Security module loaded successfully")
    print(f"Authentication required: {config.REQUIRE_AUTH}")
    print(f"API key configured: {bool(config.API_KEY)}")
