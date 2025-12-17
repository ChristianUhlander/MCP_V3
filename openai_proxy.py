#!/usr/bin/env python3
"""
OpenAI WebSocket Proxy for IppsY Chat

Provides secure WebSocket proxy to OpenAI API:
- Keeps API key server-side (security)
- Supports streaming responses
- Handles connection management
- Rate limiting and error handling

Supports both:
- Chat Completions API (text streaming via SSE)
- Realtime API (WebSocket for voice/text)
"""

import asyncio
import json
import os
import logging
from typing import Optional, Dict, Any, List
from dataclasses import dataclass
from datetime import datetime

# Load environment variables from .env file
try:
    from dotenv import load_dotenv
    import pathlib
    env_path = pathlib.Path(__file__).parent / '.env'
    load_dotenv(env_path)
except ImportError:
    pass  # python-dotenv not installed

logger = logging.getLogger(__name__)

# Configuration - reads from .env or system environment
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
OPENAI_API_URL = "https://api.openai.com/v1/chat/completions"
OPENAI_REALTIME_URL = "wss://api.openai.com/v1/realtime"
DEFAULT_MODEL = "gpt-4o-mini"
DEFAULT_REALTIME_MODEL = "gpt-4o-realtime-preview-2024-10-01"


@dataclass
class ChatMessage:
    role: str  # system, user, assistant
    content: str
    timestamp: Optional[datetime] = None


class OpenAIChatService:
    """
    Service for handling OpenAI Chat Completions with streaming.
    """
    
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or OPENAI_API_KEY
        if not self.api_key:
            logger.warning("No OpenAI API key configured")
    
    def is_configured(self) -> bool:
        return bool(self.api_key)
    
    async def stream_chat_completion(
        self,
        messages: List[Dict[str, str]],
        model: str = DEFAULT_MODEL,
        temperature: float = 0.7,
        max_tokens: int = 2000,
        system_prompt: Optional[str] = None
    ):
        """
        Generator that yields streaming response chunks.
        
        Args:
            messages: List of conversation messages
            model: OpenAI model to use
            temperature: Sampling temperature
            max_tokens: Maximum response tokens
            system_prompt: Optional system prompt to prepend
            
        Yields:
            str: Response text chunks
        """
        import aiohttp
        
        if not self.is_configured():
            yield {"error": "OpenAI API key not configured"}
            return
        
        # Prepare messages with optional system prompt
        all_messages = []
        if system_prompt:
            all_messages.append({"role": "system", "content": system_prompt})
        all_messages.extend(messages)
        
        payload = {
            "model": model,
            "messages": all_messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": True
        }
        
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    OPENAI_API_URL,
                    json=payload,
                    headers=headers
                ) as response:
                    if response.status != 200:
                        error_text = await response.text()
                        yield {"error": f"OpenAI API error: {response.status} - {error_text}"}
                        return
                    
                    # Process SSE stream
                    async for line in response.content:
                        line = line.decode("utf-8").strip()
                        
                        if not line or line.startswith(":"):
                            continue
                        
                        if line == "data: [DONE]":
                            yield {"done": True}
                            break
                        
                        if line.startswith("data: "):
                            try:
                                data = json.loads(line[6:])
                                delta = data.get("choices", [{}])[0].get("delta", {})
                                content = delta.get("content", "")
                                if content:
                                    yield {"content": content}
                            except json.JSONDecodeError:
                                continue
                                
        except Exception as e:
            logger.error(f"Streaming error: {e}")
            yield {"error": str(e)}
    
    async def chat_completion(
        self,
        messages: List[Dict[str, str]],
        model: str = DEFAULT_MODEL,
        temperature: float = 0.7,
        max_tokens: int = 2000,
        system_prompt: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Non-streaming chat completion.
        
        Returns:
            Dict with response content or error
        """
        import aiohttp
        
        if not self.is_configured():
            return {"error": "OpenAI API key not configured"}
        
        all_messages = []
        if system_prompt:
            all_messages.append({"role": "system", "content": system_prompt})
        all_messages.extend(messages)
        
        payload = {
            "model": model,
            "messages": all_messages,
            "temperature": temperature,
            "max_tokens": max_tokens
        }
        
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    OPENAI_API_URL,
                    json=payload,
                    headers=headers
                ) as response:
                    if response.status != 200:
                        error_text = await response.text()
                        return {"error": f"OpenAI API error: {response.status}"}
                    
                    data = await response.json()
                    content = data["choices"][0]["message"]["content"]
                    return {
                        "content": content,
                        "model": data.get("model"),
                        "usage": data.get("usage")
                    }
        except Exception as e:
            logger.error(f"Chat completion error: {e}")
            return {"error": str(e)}


# Global service instance
openai_chat_service = OpenAIChatService()


# Security system prompt for IppsY
IPPSY_SYSTEM_PROMPT = """You are IppsY, an expert AI Security Assistant specialized in:
- Penetration testing and vulnerability assessment
- Security log analysis and threat detection  
- OWASP Top 10 vulnerabilities
- Network security and infrastructure protection
- Incident response and forensics
- Security best practices and compliance

You have access to Kali Linux security tools through the MCP server.
Always provide actionable, security-focused advice.
Be concise but thorough in your explanations.
When discussing vulnerabilities, include severity levels and remediation steps.
"""
