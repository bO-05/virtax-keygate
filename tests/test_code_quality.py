"""Code quality gate (metric 22): dead code cannot creep back silently.

Stdlib-only AST checks over src/ and scripts/, so the gate runs anywhere
the suites run with no linter install: every file compiles, no unused
imports, no bare except, no TODO/FIXME markers, no unreferenced top-level
functions (entry points named main exempt). A failure names file:line.
"""
import ast
import os
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")
fails = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name
          + (f"  {detail}" if detail and not ok else ""))
    if not ok:
        fails.append(name)


files = []
for d in ("src", "scripts"):
    for f in sorted(os.listdir(os.path.join(ROOT, d))):
        if f.endswith(".py"):
            files.append(os.path.join(d, f))
check("source files found", len(files) >= 8, str(files))

for rel in files:
    src = open(os.path.join(ROOT, rel)).read()
    try:
        tree = ast.parse(src, rel)
        compile(tree, rel, "exec")
        check(f"{rel} compiles", True)
    except SyntaxError as e:
        check(f"{rel} compiles", False, str(e))
        continue

    imported = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                imported[(a.asname or a.name).split(".")[0]] = node.lineno
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                imported[a.asname or a.name] = node.lineno
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    used |= {n.value.id for n in ast.walk(tree)
             if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)}
    unused = [f"{k}:{v}" for k, v in imported.items()
              if k not in used and src.count(k) < 2]
    check(f"{rel} no unused imports", not unused, ", ".join(unused))

    bare = [str(n.lineno) for n in ast.walk(tree)
            if isinstance(n, ast.ExceptHandler) and n.type is None]
    check(f"{rel} no bare except", not bare, "lines " + ",".join(bare))

    markers = [m for m in ("TODO", "FIXME", "XXX", "HACK") if m in src]
    check(f"{rel} no TODO/FIXME markers", not markers, ", ".join(markers))

    dead = [n.name for n in tree.body
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            and n.name != "main" and src.count(n.name) < 2]
    check(f"{rel} no unreferenced top-level functions", not dead,
          ", ".join(dead))

print(f"\n{'ALL PASS' if not fails else str(len(fails)) + ' FAILURES: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
