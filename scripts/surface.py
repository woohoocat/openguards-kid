import ast, pathlib

out = []
for root in ("common", "server/app"):
    for p in sorted(pathlib.Path(root).rglob("*.py")):
        tree = ast.parse(p.read_text(encoding="utf-8"))
        out.append(f"## {p.as_posix()}")
        nodes = [n for n in ast.walk(tree)
                 if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
        for n in sorted(nodes, key=lambda n: n.lineno):
            if isinstance(n, ast.ClassDef):
                out.append(f"class {n.name}")
            else:
                kw = "async def" if isinstance(n, ast.AsyncFunctionDef) else "def"
                ret = f" -> {ast.unparse(n.returns)}" if n.returns else ""
                out.append(f"{kw} {n.name}({ast.unparse(n.args)}){ret}")
pathlib.Path("docs").mkdir(exist_ok=True)
pathlib.Path("docs/SURFACE.txt").write_text("\n".join(out), encoding="utf-8")