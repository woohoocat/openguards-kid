"""Generate docs/SURFACE.txt: the API surface of agent/, common/ and server/.

Standard library only (Python 3.9+, no pip install needed). Run from the repo root:

    python surface.py              # public names only, tests/ skipped
    python surface.py --private    # also include _private names
    python surface.py --tests      # also include tests/ directories
    python surface.py -o out.txt   # write somewhere else

For every .py file it lists, in source order:
  1. Classes (with bases) and their data: Pydantic fields, dataclass fields,
     SQLAlchemy Mapped[...] / Column(...) / relationship(...), enum members,
     __tablename__, __table_args__, model_config.
  2. Functions and methods with decorators, full parameter type hints
     (defaults included) and the return type.
  3. The first line of every module / class / function docstring.
  4. Module-level (and class-level) ALL_CAPS constants.
"""

from __future__ import annotations

import argparse
import ast
import pathlib
import re
import sys

ROOTS = ("agent", "common", "server")
SKIP_DIRS = {"__pycache__", ".git", ".venv", "venv", "node_modules", "build", "dist", "vectors"}
TEST_DIRS = {"tests", "test"}

MAX_CONST = 70   # max chars of a constant's value
MAX_FIELD = 140  # max chars of a field/column definition, e.g. mapped_column(...)
MAX_DECO = 100   # max chars of a decorator

CONST_RE = re.compile(r"^_?[A-Z][A-Z0-9_]+$")  # ALL_CAPS, at least 2 chars (skips TypeVar "T")
ENUM_BASE_RE = re.compile(r"(Enum|Flag)$")

# Callables that declare a field/column when used as `name = factory(...)`.
FIELD_FACTORIES = {
    "Column", "mapped_column", "relationship", "synonym", "column_property",
    "composite", "deferred", "association_proxy",  # SQLAlchemy
    "Field", "PrivateAttr", "field",              # Pydantic / dataclasses
}
KEPT_DUNDER_METHODS = {"__init__", "__call__", "__enter__", "__exit__", "__aenter__", "__aexit__"}
KEPT_CLASS_ATTRS = {"__tablename__", "__table_args__", "model_config"}

FUNC_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)
TRY_NODES = (ast.Try, getattr(ast, "TryStar", ast.Try))


def squash(text: str, limit: int | None = None) -> str:
    """Collapse whitespace to a single line and optionally truncate."""
    text = " ".join(text.split())
    if limit is not None and len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text


def src(node: ast.AST, limit: int | None = None) -> str:
    return squash(ast.unparse(node), limit)


def first_doc_line(node: ast.AST) -> str:
    doc = ast.get_docstring(node)  # type: ignore[arg-type]
    return squash(doc.splitlines()[0]) if doc else ""


def call_name(value: ast.AST) -> str:
    """Last dotted segment of the callee: sa.Column(...) -> 'Column'."""
    if isinstance(value, ast.Call):
        return src(value.func).split(".")[-1]
    return ""


class Emitter:
    def __init__(self, include_private: bool) -> None:
        self.include_private = include_private
        self.lines: list[str] = []

    # -- visibility -------------------------------------------------------
    def visible(self, name: str) -> bool:
        return self.include_private or not name.startswith("_")

    def func_visible(self, name: str) -> bool:
        return self.visible(name) or name in KEPT_DUNDER_METHODS

    def attr_visible(self, name: str) -> bool:
        return self.visible(name) or name in KEPT_CLASS_ATTRS

    # -- output helpers ---------------------------------------------------
    def add(self, indent: str, text: str) -> None:
        self.lines.append(f"{indent}{text}")

    def doc(self, node: ast.AST, indent: str) -> None:
        text = first_doc_line(node)
        if text:
            self.add(indent, f'"""{text}"""')

    def decorators(self, node: ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef, indent: str) -> None:
        for d in node.decorator_list:
            self.add(indent, "@" + src(d, MAX_DECO))

    # -- node handlers ----------------------------------------------------
    def class_def(self, node: ast.ClassDef, indent: str) -> None:
        if not self.visible(node.name):
            return
        self.decorators(node, indent)
        bases = [src(b) for b in node.bases] + [src(k) for k in node.keywords]
        head = f"class {node.name}" + (f"({', '.join(bases)})" if bases else "")
        self.add(indent, head)
        self.doc(node, indent + "    ")
        is_enum = any(ENUM_BASE_RE.search(src(b)) for b in node.bases)
        self.body(node.body, indent + "    ", in_class=True, enum=is_enum)

    def func_def(self, node: ast.FunctionDef | ast.AsyncFunctionDef, indent: str) -> None:
        if not self.func_visible(node.name):
            return
        self.decorators(node, indent)
        kw = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
        ret = f" -> {src(node.returns)}" if node.returns else ""
        self.add(indent, f"{kw} {node.name}({src(node.args)}){ret}")
        self.doc(node, indent + "    ")

    def attribute(self, node: ast.Assign | ast.AnnAssign, indent: str, in_class: bool, enum: bool) -> None:
        if isinstance(node, ast.AnnAssign):
            if not isinstance(node.target, ast.Name):
                return
            name = node.target.id
            if in_class:
                if not self.attr_visible(name):
                    return
                limit = MAX_FIELD
            else:
                if not (CONST_RE.match(name) and self.visible(name)):
                    return
                limit = MAX_CONST
            value = "" if node.value is None else f" = {src(node.value, limit)}"
            self.add(indent, f"{name}: {src(node.annotation)}{value}")
            return

        factory = call_name(node.value)
        for target in node.targets:
            if not isinstance(target, ast.Name):
                continue
            name = target.id
            if in_class:
                if not self.attr_visible(name):
                    continue
                if name in KEPT_CLASS_ATTRS or factory in FIELD_FACTORIES:
                    limit = MAX_FIELD
                elif enum or CONST_RE.match(name):
                    limit = MAX_CONST
                else:
                    continue
            else:
                if not (CONST_RE.match(name) and self.visible(name)):
                    continue
                limit = MAX_CONST
            self.add(indent, f"{name} = {src(node.value, limit)}")

    def body(self, body: list[ast.stmt], indent: str, in_class: bool = False, enum: bool = False) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                self.class_def(node, indent)
            elif isinstance(node, FUNC_NODES):
                self.func_def(node, indent)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                self.attribute(node, indent, in_class, enum)
            elif isinstance(node, ast.If):  # if TYPE_CHECKING / platform branches
                self.body(node.body, indent, in_class, enum)
                self.body(node.orelse, indent, in_class, enum)
            elif isinstance(node, TRY_NODES):
                self.body(node.body, indent, in_class, enum)
                for handler in node.handlers:
                    self.body(handler.body, indent, in_class, enum)
                self.body(node.orelse, indent, in_class, enum)
                self.body(node.finalbody, indent, in_class, enum)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                self.body(node.body, indent, in_class, enum)


def describe(path: pathlib.Path, include_private: bool) -> list[str]:
    """Return the SURFACE block of one file ([] if it has nothing to show)."""
    header = f"## {path.as_posix()}"
    try:
        tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
    except SyntaxError as exc:
        print(f"warning: cannot parse {path}: {exc}", file=sys.stderr)
        return [header, f"!! SyntaxError line {exc.lineno}: {exc.msg}"]
    em = Emitter(include_private)
    em.doc(tree, "")
    em.body(tree.body, "")
    return [header, *em.lines] if em.lines else []


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Write the code surface of agent/, common/, server/.")
    ap.add_argument("--private", action="store_true", help="also include _private names")
    ap.add_argument("--tests", action="store_true", help="also include tests/ directories")
    ap.add_argument("-o", "--out", default="docs/SURFACE.txt", help="output file (default: docs/SURFACE.txt)")
    args = ap.parse_args(argv)

    skip = SKIP_DIRS if args.tests else SKIP_DIRS | TEST_DIRS
    blocks: list[list[str]] = []
    for root in ROOTS:
        base = pathlib.Path(root)
        if not base.is_dir():
            print(f"warning: {root}/ not found (run from the repo root)", file=sys.stderr)
            continue
        for p in sorted(base.rglob("*.py"), key=lambda x: x.as_posix()):
            if skip & set(p.parts):
                continue
            block = describe(p, args.private)
            if block:
                blocks.append(block)

    if not blocks:
        print("error: no Python files found - run from the repo root", file=sys.stderr)
        return 1

    lines = [
        "# SURFACE.txt - generated by surface.py, do not edit by hand.",
        f"# Roots: {', '.join(ROOTS)}",
    ]
    for block in blocks:
        lines.append("")
        lines.extend(block)

    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8", newline="\n") as f:  # LF on Windows -> clean git diffs
        f.write("\n".join(lines) + "\n")
    print(f"wrote {out.as_posix()}: {len(blocks)} files, {len(lines)} lines")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())