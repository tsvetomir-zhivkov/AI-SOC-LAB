"""Test package. Sensors import the LLM client at import time, which needs these settings;
tests never call the LLM (they use fakes), so harmless placeholders are enough."""
import os

os.environ.setdefault("LLM_BASE_URL", "http://127.0.0.1:1/v1")
os.environ.setdefault("LLM_MODEL", "test-model")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("COMMANDER_BASE_URL", "http://127.0.0.1:1/v1")
os.environ.setdefault("COMMANDER_MODEL", "test-model")
