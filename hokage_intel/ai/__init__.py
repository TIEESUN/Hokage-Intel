"""AI Threat Intel module.

Uses LiteLLM as a router so the user can plug in any provider with one key:
Groq (default, free, fast), Gemini Flash (free fallback), OpenAI, Anthropic.

Ollama is supported for users who want fully local inference with no API key.
"""
