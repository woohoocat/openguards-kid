"""Generate docs/SURFACE.txt: real public signatures of the project (run from the repo root)."""

from __future__ import annotations

import ast
import pathlib

ROOTS = ("common", "server/app", "server/tools", "agent")
SKIP_DIRS = {"tests", "__pycache__", "vectors"}
MAX_CONST = 70

out: list[str] = []


def decorators(node: ast.AST) -> list[str]:
    names = []
    for d in getattr(node, "decorator_list", []):
        text = ast.unparse(d)
        if text.split("(")[0] in {
            "property", "classmethod", "staticmethod", "dataclass", "contextmanager",
            "dataclasses.dataclass", "abstractmethod",
        }:
            names.append(text)
    return names


def emit_body(body: list[ast.stmt], indent: str, in_class: bool) -> None:
    for node in body:
        if isinstance(node, ast.ClassDef):
            for d in decorators(node):
                out.append(f"{indent}@{d}")
            bases = ", ".join(ast.unparse(b) for b in node.bases)
            out.append(f"{indent}class {node.name}({bases})" if bases else f"{indent}class {node.name}")
            emit_body(node.body, indent + "    ", True)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("_") and node.name != "__init__":
                continue
            for d in decorators(node):
                out.append(f"{indent}@{d}")
            kw = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            ret = f" -> {ast.unparse(node.returns)}" if node.returns else ""
            out.append(f"{indent}{kw} {node.name}({ast.unparse(node.args)}){ret}")
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if in_class and not node.target.id.startswith("_"):
                out.append(f"{indent}{node.target.id}: {ast.unparse(node.annotation)}")
            elif not in_class and node.target.id.isupper():
                value = "" if node.value is None else " = " + ast.unparse(node.value)[:MAX_CONST]
                out.append(f"{indent}{node.target.id}: {ast.unparse(node.annotation)}{value}")
        elif isinstance(node, ast.Assign) and not in_class:
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id.isupper():
                    out.append(f"{indent}{t.id} = {ast.unparse(node.value)[:MAX_CONST]}")


for root in ROOTS:
    base = pathlib.Path(root)
    if not base.exists():
        continue
    for p in sorted(base.rglob("*.py")):
        if SKIP_DIRS & set(p.parts):
            continue
        tree = ast.parse(p.read_text(encoding="utf-8"))
        out.append(f"## {p.as_posix()}")
        emit_body(tree.body, "", False)

pathlib.Path("docs").mkdir(exist_ok=True)
pathlib.Path("docs/SURFACE.txt").write_text("\n".join(out) + "\n", encoding="utf-8")