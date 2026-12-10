#!/usr/bin/env python3
"""Static architecture check, runnable without application dependencies."""
import ast
from importlib.util import resolve_name
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def dependencies(path, app_root):
    relative = path.relative_to(app_root).with_suffix("")
    module = "app." + ".".join(relative.parts)
    package = module.removesuffix(".__init__") if path.stem == "__init__" else module.rsplit(".", 1)[0]
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.extend((item.name, node.lineno) for item in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = resolve_name("." * node.level + (node.module or ""), package) if node.level else node.module or ""
            result.append((base, node.lineno))
            result.extend((base + "." + item.name, node.lineno) for item in node.names)
        elif isinstance(node, ast.Call):
            function = node.func
            if ((isinstance(function, ast.Name) and function.id in {"__import__", "eval", "exec"})
                    or (isinstance(function, ast.Attribute) and function.attr == "import_module")):
                result.append(("!dynamic_import_or_code", node.lineno))
    return result


def under(module, prefix):
    return module == prefix or module.startswith(prefix + ".")


def check(app_root):
    problems = []
    shared = ("app.context", "app.llm", "app.models", "app.analysis", "app.findings", "app.reports")
    for area, forbidden in (("agent_v2", "app.agent"), ("agent", "app.agent_v2")):
        for path in sorted((app_root / area).rglob("*.py")):
            for module, line in dependencies(path, app_root):
                reason = None
                if under(module, forbidden):
                    reason = "V1/V2 internal dependency"
                if area == "agent_v2":
                    if module == "!dynamic_import_or_code":
                        reason = "dynamic import/code bypass"
                    if any(under(module, prefix) for prefix in shared) and "gateways" not in path.parts:
                        reason = "shared capability bypasses Gateway"
                    if any(under(module, "app.models." + name) for name in (
                        "AgentRun", "AgentAssessment", "AgentEvent", "AgentTrace", "FindingReview")):
                        reason = "V2 may not access V1 stores or human review models"
                    if under(module, "app.models.Finding") and path.name != "publication.py":
                        reason = "Finding business writes must use the publication Gateway"
                if reason:
                    problems.append(f"{path.relative_to(app_root)}:{line}: {reason}: {module}")
            if area == "agent_v2":
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else []
                    if any(isinstance(target, ast.Attribute) and target.attr == "status"
                           and isinstance(target.value, ast.Name) and target.value.id in {"finding", "review"} for target in targets):
                        problems.append(f"{path.relative_to(app_root)}:{node.lineno}: Agent cannot change human review status")
    return problems


def main():
    problems = check(ROOT / "backend" / "app")
    if problems:
        print("\n".join(problems))
        return 1
    print("PASS: V1/V2 independent; reviewed shared capabilities accessed through Gateways.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
