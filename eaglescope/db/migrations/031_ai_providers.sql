-- AI assistant: local servers (Ollama, OpenAI-compatible) need an address the admin
-- sets. Cloud providers leave it empty; their addresses are fixed in code.
-- provider is now one of: off / anthropic / openai / ollama / openai_compatible.

ALTER TABLE ai_settings ADD COLUMN base_url TEXT NOT NULL DEFAULT '';
