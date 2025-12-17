#!/usr/bin/env python3

"""
Configuration Management for Kali MCP Server
Centralized configuration with validation
"""

import os
import secrets
from dataclasses import dataclass
from typing import Optional


@dataclass
class Config:
    """Main configuration class for the Kali MCP Server"""
    
    # Server Configuration
    API_PORT: int = int(os.environ.get("API_PORT", 5000))
    DEBUG_MODE: bool = os.environ.get("DEBUG_MODE", "0").lower() in ("1", "true", "yes", "y")
    HOST: str = os.environ.get("HOST", "0.0.0.0")
    
    # Timeout Configuration
    COMMAND_TIMEOUT: int = int(os.environ.get("COMMAND_TIMEOUT", 3600))
    REQUEST_TIMEOUT: int = int(os.environ.get("REQUEST_TIMEOUT", 3600))
    
    # Security Configuration
    API_KEY: str = os.environ.get("API_KEY", "")
    REQUIRE_AUTH: bool = os.environ.get("REQUIRE_AUTH", "false").lower() in ("1", "true", "yes", "y")
    
    # Rate Limiting
    RATE_LIMIT_ENABLED: bool = os.environ.get("RATE_LIMIT_ENABLED", "true").lower() in ("1", "true", "yes", "y")
    RATE_LIMIT_PER_MINUTE: int = int(os.environ.get("RATE_LIMIT_PER_MINUTE", 10))
    RATE_LIMIT_PER_HOUR: int = int(os.environ.get("RATE_LIMIT_PER_HOUR", 400))
    RATE_LIMIT_PER_DAY: int = int(os.environ.get("RATE_LIMIT_PER_DAY", 2000))
    
    # Logging Configuration
    LOG_LEVEL: str = os.environ.get("LOG_LEVEL", "INFO")
    LOG_FILE: Optional[str] = os.environ.get("LOG_FILE", None)
    
    # Performance Configuration
    MAX_WORKERS: int = int(os.environ.get("MAX_WORKERS", 4))
    
    # Cache Configuration
    CACHE_HEALTH_CHECK: bool = os.environ.get("CACHE_HEALTH_CHECK", "true").lower() in ("1", "true", "yes", "y")
    CACHE_TTL_SECONDS: int = int(os.environ.get("CACHE_TTL_SECONDS", 300))
    
    def __post_init__(self):
        """Validate configuration after initialization"""
        self.validate()
        
        # Generate API key if auth is required but no key is set
        if self.REQUIRE_AUTH and not self.API_KEY:
            self.API_KEY = secrets.token_hex(32)
            print(f"\n{'='*60}")
            print(f"Generated new API key: {self.API_KEY}")
            print(f"Set this in your environment: export API_KEY={self.API_KEY}")
            print(f"{'='*60}\n")
    
    def validate(self):
        """Validate configuration values"""
        # Port validation
        if not 1024 <= self.API_PORT <= 65535:
            raise ValueError(f"Invalid API_PORT: {self.API_PORT}. Must be between 1024 and 65535")
        
        # Timeout validation
        if self.COMMAND_TIMEOUT < 1:
            raise ValueError(f"Invalid COMMAND_TIMEOUT: {self.COMMAND_TIMEOUT}. Must be at least 1 second")
        
        if self.REQUEST_TIMEOUT < 1:
            raise ValueError(f"Invalid REQUEST_TIMEOUT: {self.REQUEST_TIMEOUT}. Must be at least 1 second")
        
        # Workers validation
        if self.MAX_WORKERS < 1:
            raise ValueError(f"Invalid MAX_WORKERS: {self.MAX_WORKERS}. Must be at least 1")
        
        # Log level validation
        valid_log_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
        if self.LOG_LEVEL.upper() not in valid_log_levels:
            raise ValueError(f"Invalid LOG_LEVEL: {self.LOG_LEVEL}. Must be one of {valid_log_levels}")
        
        # Rate limit validation
        if self.RATE_LIMIT_PER_MINUTE < 1:
            raise ValueError(f"Invalid RATE_LIMIT_PER_MINUTE: {self.RATE_LIMIT_PER_MINUTE}")
        if self.RATE_LIMIT_PER_HOUR < 1:
            raise ValueError(f"Invalid RATE_LIMIT_PER_HOUR: {self.RATE_LIMIT_PER_HOUR}")
        if self.RATE_LIMIT_PER_DAY < 1:
            raise ValueError(f"Invalid RATE_LIMIT_PER_DAY: {self.RATE_LIMIT_PER_DAY}")
    
    def to_dict(self):
        """Convert config to dictionary (hiding sensitive values)"""
        return {
            "API_PORT": self.API_PORT,
            "DEBUG_MODE": self.DEBUG_MODE,
            "HOST": self.HOST,
            "COMMAND_TIMEOUT": self.COMMAND_TIMEOUT,
            "REQUEST_TIMEOUT": self.REQUEST_TIMEOUT,
            "REQUIRE_AUTH": self.REQUIRE_AUTH,
            "API_KEY_SET": bool(self.API_KEY),  # Don't expose actual key
            "RATE_LIMIT_ENABLED": self.RATE_LIMIT_ENABLED,
            "LOG_LEVEL": self.LOG_LEVEL,
            "MAX_WORKERS": self.MAX_WORKERS,
            "CACHE_HEALTH_CHECK": self.CACHE_HEALTH_CHECK,
            "CACHE_TTL_SECONDS": self.CACHE_TTL_SECONDS
        }
    
    def get_flask_config(self):
        """
        Return Flask-specific configuration dictionary.
        Maps our config values to Flask's expected config keys.
        
        This method is called by kali_server_v4.py to configure the Flask app.
        
        Returns:
            dict: Flask configuration options
        """
        return {
            "DEBUG": self.DEBUG_MODE,                          # Enable/disable Flask debug mode
            "SECRET_KEY": self.API_KEY or secrets.token_hex(32),  # Required for sessions/cookies
            "JSON_SORT_KEYS": False,                           # Preserve JSON key order in responses
            "MAX_CONTENT_LENGTH": 16 * 1024 * 1024,            # 16MB max request size
        }


# Create global config instance
config = Config()


if __name__ == "__main__":
    # Test configuration
    print("Configuration loaded successfully:")
    print(config.to_dict())
    print("\nFlask config:")
    print(config.get_flask_config())
