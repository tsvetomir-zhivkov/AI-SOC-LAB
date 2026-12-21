"""Check that rule-only sensors never import the LLM client, directly or indirectly.

Usage (from the agent folder):  python tests/check_no_llm.py
"""
import ast
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE_ONLY = ["flow_sensor.py", "dns_sensor.py", "auth_sensor.py", "firewall_check.py"]
FORBIDDEN = {"llm", "openai", "agent_loop"}


def imports(path):
    """Top-level module names imported by one file."""
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read(), path)
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return names


def closure(start):
    """All modules reachable from `start`, following only our own local files."""
    seen, todo = set(), [start[:-3]]
    while todo:
        mod = todo.pop()
        if mod in seen:
            continue
        seen.add(mod)
        path = os.path.join(HERE, mod + ".py")
        if os.path.exists(path):
            todo.extend(imports(path))
    return seen


failed = False
for program in RULE_ONLY:
    bad = closure(program) & FORBIDDEN
    print(f"{program:20} {'FAIL imports ' + str(sorted(bad)) if bad else 'OK (no LLM)'}")
    failed |= bool(bad)
sys.exit(1 if failed else 0)
