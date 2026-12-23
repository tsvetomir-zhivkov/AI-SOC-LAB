"""Test package. Sensors import the LLM client at import time, which needs these settings;
tests never call the LLM (they use fakes), so harmless placeholders are enough."""
import os
import sys

# The code lives in folders; every folder is on the import path (the same list as
# PYTHONPATH in agent/Dockerfile), so "import db" works on WSL too.
_AGENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _folder in ("", "LLM", "DB", "Commander", "Executor", "sensors", "prompts", "administrator"):
    _path = os.path.join(_AGENT, _folder)
    if _path not in sys.path:
        sys.path.append(_path)

os.environ.setdefault("LLM_BASE_URL", "http://127.0.0.1:1/v1")
os.environ.setdefault("LLM_MODEL", "test-model")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:1/0")
os.environ.setdefault("COMMANDER_BASE_URL", "http://127.0.0.1:1/v1")
os.environ.setdefault("COMMANDER_MODEL", "test-model")
