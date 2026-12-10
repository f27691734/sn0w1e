#!/usr/bin/env python3
"""Fail closed on legacy Agent dependencies and shared-capability bypasses."""
import ast
from importlib.util import resolve_name
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def check(root):
    errors = []
    shared = ("app.context", "app.analysis", "app.llm", "app.findings", "app.reports", "app.models", "app.scanner")
    for path in sorted((root / "security_agent").rglob("*.py")):
        module = "app." + ".".join(path.relative_to(root).with_suffix("").parts)
        package = module.removesuffix(".__init__") if path.name == "__init__.py" else module.rsplit(".", 1)[0]
        tree = ast.parse(path.read_text(), filename=str(path))
        imports = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.extend((alias.name, node.lineno) for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                base = resolve_name("." * node.level + (node.module or ""), package) if node.level else node.module or ""
                imports.append((base, node.lineno))
                imports.extend((base + "." + alias.name, node.lineno) for alias in node.names)
            elif isinstance(node, ast.Call):
                function = node.func
                if (isinstance(function, ast.Name) and function.id in {"__import__", "eval", "exec"}
                        or isinstance(function, ast.Attribute) and function.attr == "import_module"):
                    errors.append(f"{path}:{node.lineno}: dynamic execution/import prohibited")
        for name, line in imports:
            if any(name == prefix or name.startswith(prefix + ".") for prefix in ("app.agent", "app.agent_v2", "app.worker")):
                errors.append(f"{path}:{line}: legacy Agent dependency: {name}")
            if any(name == prefix or name.startswith(prefix + ".") for prefix in shared) and "gateways" not in path.parts:
                errors.append(f"{path}:{line}: shared capability outside Gateway: {name}")
            if name.startswith("app.models.FindingReview"):
                errors.append(f"{path}:{line}: Agent may not access human review writes")
        for node in ast.walk(tree):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else []
            if any(isinstance(item, ast.Attribute) and item.attr == "status" and isinstance(item.value, ast.Name)
                    and item.value.id in {"finding", "review"} for item in targets):
                errors.append(f"{path}:{node.lineno}: Agent cannot modify human status")
    return errors


if __name__ == "__main__":
    errors = check(ROOT / "backend/app")
    print("\n".join(errors) if errors else "PASS: independent Security Agent; shared capabilities use reviewed Gateways.")
    raise SystemExit(bool(errors))
