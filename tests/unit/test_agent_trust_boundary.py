"""AST trust-boundary test ensuring agents never import Docker or shell executors."""

from __future__ import annotations

import ast
from pathlib import Path

AGENTS_DIR = Path(__file__).resolve().parents[2] / "src" / "hiveward" / "agents"
FORBIDDEN_MODULES = frozenset(
    {"docker", "subprocess", "httpx", "urllib", "requests", "socket", "sqlite3"}
)


def _check_file(path: Path) -> list[str]:
    violations: list[str] = []
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_MODULES:
                    violations.append(f"{path}:{node.lineno}: forbidden import '{alias.name}'")
        elif isinstance(node, ast.ImportFrom):
            module_root = (node.module or "").split(".")[0]
            if module_root in FORBIDDEN_MODULES:
                violations.append(f"{path}:{node.lineno}: forbidden import from '{node.module}'")
            if module_root == "os":
                for alias in node.names:
                    if alias.name == "system":
                        violations.append(
                            f"{path}:{node.lineno}: forbidden 'from os import system'"
                        )
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "system"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "os"
        ):
            violations.append(f"{path}:{node.lineno}: forbidden call 'os.system()'")
    return violations


def test_agents_never_import_docker_subprocess_or_os_system() -> None:
    agent_files = sorted(AGENTS_DIR.rglob("*.py"))
    assert agent_files, f"Expected Python files under {AGENTS_DIR}"
    violations: list[str] = []
    for file_path in agent_files:
        violations.extend(_check_file(file_path))
    assert not violations, "Agent trust boundary violated:\n" + "\n".join(violations)
