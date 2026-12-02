import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = ROOT / "docs"

SHARDS = {
    "SURFACE_COMMON.txt": ["common"],
    "SURFACE_AGENT.txt": ["agent"],
    "SURFACE_SERVER.txt": ["server"],
    "SURFACE_DASHBOARD.txt": ["dashboard", "server/app/web"],
}

EXCLUDE_PARTS = {"tests", "tools", "__pycache__", ".venv", "venv", "static", "templates"}


def is_excluded(path: Path) -> bool:
    return any(part in EXCLUDE_PARTS for part in path.parts)


def format_arg(arg: ast.arg, default: ast.expr | None = None) -> str:
    s = arg.arg
    if arg.annotation:
        s += f": {ast.unparse(arg.annotation)}"
    if default is not None:
        s += f" = {ast.unparse(default)}"
    return s


def format_arguments(args: ast.arguments) -> str:
    parts: list[str] = []
    pos_args = args.posonlyargs + args.args
    defaults_offset = len(pos_args) - len(args.defaults)

    for i, arg in enumerate(pos_args):
        default = args.defaults[i - defaults_offset] if i >= defaults_offset else None
        parts.append(format_arg(arg, default))
        if i == len(args.posonlyargs) - 1 and args.posonlyargs:
            parts.append("/")

    if args.vararg:
        parts.append(f"*{format_arg(args.vararg)}")
    elif args.kwonlyargs:
        parts.append("*")

    for kwarg, kw_default in zip(args.kwonlyargs, args.kw_defaults):
        parts.append(format_arg(kwarg, kw_default))

    if args.kwarg:
        parts.append(f"**{format_arg(args.kwarg)}")

    return ", ".join(parts)


def format_func(node: ast.FunctionDef | ast.AsyncFunctionDef, indent: str = "") -> str:
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    sig = f"{indent}{prefix} {node.name}({format_arguments(node.args)})"
    if node.returns:
        sig += f" -> {ast.unparse(node.returns)}"
    return sig + ":"


def extract_file_surface(py_file: Path) -> list[str]:
    try:
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))
    except Exception as exc:
        return [f"# ERROR parsing {py_file}: {exc}"]

    lines: list[str] = []

    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id.isupper():
                    lines.append(f"{target.id} = {ast.unparse(node.value)}")
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id.isupper():
                val = f" = {ast.unparse(node.value)}" if node.value else ""
                lines.append(f"{node.target.id}: {ast.unparse(node.annotation)}{val}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_"):
                lines.append(format_func(node))
        elif isinstance(node, ast.ClassDef):
            if node.name.startswith("_"):
                continue
            bases = f"({', '.join(ast.unparse(b) for b in node.bases)})" if node.bases else ""
            lines.append(f"class {node.name}{bases}:")
            class_items: list[str] = []
            for item in node.body:
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    if not item.target.id.startswith("_"):
                        val = f" = {ast.unparse(item.value)}" if item.value else ""
                        class_items.append(f"    {item.target.id}: {ast.unparse(item.annotation)}{val}")
                elif isinstance(item, ast.Assign):
                    for t in item.targets:
                        if isinstance(t, ast.Name) and not t.id.startswith("_"):
                            class_items.append(f"    {t.id} = {ast.unparse(item.value)}")
                elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if item.name == "__init__" or not item.name.startswith("_"):
                        class_items.append(format_func(item, indent="    "))
            if not class_items:
                class_items.append("    pass")
            lines.extend(class_items)

    return lines


def build_shard(output_name: str, folders: list[str]) -> None:
    out_lines: list[str] = []
    seen_files: set[Path] = set()
    for folder in folders:
        base = ROOT / folder
        if not base.exists():
            continue
        for py_file in sorted(base.rglob("*.py")):
            if py_file in seen_files or is_excluded(py_file.relative_to(ROOT)):
                continue
            seen_files.add(py_file)
            rel = py_file.relative_to(ROOT).as_posix()
            extracted = extract_file_surface(py_file)
            if extracted:
                out_lines.append(f"=== {rel} ===")
                out_lines.extend(extracted)
                out_lines.append("")

    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    out_path = DOCS_DIR / output_name
    out_path.write_text("\n".join(out_lines).rstrip() + "\n", encoding="utf-8")
    print(f"Wrote {out_path.relative_to(ROOT)} ({out_path.stat().st_size} bytes)")


def main() -> None:
    for out_name, folders in SHARDS.items():
        build_shard(out_name, folders)


if __name__ == "__main__":
    main()