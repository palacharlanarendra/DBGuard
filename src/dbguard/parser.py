"""AST-based parser for Alembic migration files."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from dbguard.models import ArgValue, MigrationOperation

_IGNORE_RE = re.compile(r"#\s*dbguard:\s*ignore(?:\s+([A-Za-z0-9_,\-\s]+))?", re.IGNORECASE)


def _extract_ignore_comments(source: str) -> dict[int, set[str]]:
    """Map 1-based line numbers to sets of ignored rule IDs/names."""
    ignores: dict[int, set[str]] = {}
    for lineno, line in enumerate(source.splitlines(), start=1):
        match = _IGNORE_RE.search(line)
        if not match:
            continue
        raw_tokens = match.group(1)
        if not raw_tokens or not raw_tokens.strip():
            ignores[lineno] = {"all"}
        else:
            tokens = {
                tok.strip().lower()
                for tok in re.split(r"[,\s]+", raw_tokens.strip())
                if tok.strip()
            }
            ignores[lineno] = tokens or {"all"}
    return ignores


def _node_to_arg_value(node: ast.AST, source_lines: list[str]) -> ArgValue:
    """Convert an AST expression node into an ArgValue."""
    segment = ast.get_source_segment("\n".join(source_lines), node) or ast.dump(node)
    try:
        literal = ast.literal_eval(node)
        return ArgValue(literal=literal, is_literal=True, source=segment)
    except (ValueError, TypeError):
        return ArgValue(literal=None, is_literal=False, source=segment)


def extract_column_call_info(node: ast.AST) -> dict[str, ArgValue] | None:
    """If an AST node is a `sa.Column(...)` or `Column(...)` call, extract its details."""
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    is_column_call = (
        (isinstance(func, ast.Name) and func.id == "Column")
        or (isinstance(func, ast.Attribute) and func.attr == "Column")
    )
    if not is_column_call:
        return None

    info: dict[str, ArgValue] = {}
    if node.args:
        try:
            col_name = ast.literal_eval(node.args[0])
            info["name"] = ArgValue(literal=col_name, is_literal=True, source=str(col_name))
        except (ValueError, TypeError):
            pass
    for kw in node.keywords:
        if kw.arg:
            try:
                val = ast.literal_eval(kw.value)
                info[kw.arg] = ArgValue(literal=val, is_literal=True, source=repr(val))
            except (ValueError, TypeError):
                info[kw.arg] = ArgValue(literal=None, is_literal=False, source=ast.dump(kw.value))
    return info


class _MigrationVisitor(ast.NodeVisitor):
    """Walks an Alembic migration AST and collects MigrationOperation records."""

    def __init__(self, source: str) -> None:
        self.source = source
        self.source_lines = source.splitlines()
        self.ignores = _extract_ignore_comments(source)
        self.operations: list[MigrationOperation] = []
        self._func_stack: list[str] = ["<module>"]
        self._batch_stack: list[tuple[str | None, str]] = []  # (alias, table_name)
        self._autocommit_depth: int = 0
        self._raw_nodes: dict[int, ast.Call] = {}

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._func_stack.append(node.name)
        self.generic_visit(node)
        self._func_stack.pop()

    def visit_With(self, node: ast.With) -> None:
        entered_batch = 0
        entered_autocommit = False

        for item in node.items:
            ctx = item.context_expr
            if isinstance(ctx, ast.Call) and isinstance(ctx.func, ast.Attribute):
                attr = ctx.func.attr
                if attr == "batch_alter_table":
                    table_name = "<unknown>"
                    if ctx.args:
                        try:
                            val = ast.literal_eval(ctx.args[0])
                            if isinstance(val, str):
                                table_name = val
                        except (ValueError, TypeError):
                            pass
                    for kw in ctx.keywords:
                        if kw.arg == "table_name":
                            try:
                                val = ast.literal_eval(kw.value)
                                if isinstance(val, str):
                                    table_name = val
                            except (ValueError, TypeError):
                                pass
                    alias = item.optional_vars.id if isinstance(item.optional_vars, ast.Name) else None
                    self._batch_stack.append((alias, table_name))
                    entered_batch += 1
                elif attr == "autocommit_block":
                    self._autocommit_depth += 1
                    entered_autocommit = True

        for stmt in node.body:
            self.visit(stmt)

        for _ in range(entered_batch):
            self._batch_stack.pop()
        if entered_autocommit:
            self._autocommit_depth -= 1

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            caller = node.func.value.id
            op_name = node.func.attr

            in_batch_table: str | None = None
            is_op_call = caller == "op"

            if not is_op_call and self._batch_stack:
                alias, table_name = self._batch_stack[-1]
                if alias == caller:
                    is_op_call = True
                    in_batch_table = table_name

            if is_op_call:
                args = [_node_to_arg_value(arg, self.source_lines) for arg in node.args]
                kwargs = {
                    kw.arg: _node_to_arg_value(kw.value, self.source_lines)
                    for kw in node.keywords
                    if kw.arg is not None
                }
                ignored = set()
                ignored.update(self.ignores.get(node.lineno, set()))
                ignored.update(self.ignores.get(node.lineno - 1, set()))

                op = MigrationOperation(
                    op_name=op_name,
                    args=args,
                    kwargs=kwargs,
                    line=node.lineno,
                    col_offset=node.col_offset,
                    function_name=self._func_stack[-1],
                    in_batch_table=in_batch_table,
                    in_autocommit=self._autocommit_depth > 0,
                    ignored_rules=ignored,
                )
                # Attach AST node reference for deeper inspection (e.g., sa.Column(...))
                setattr(op, "_ast_node", node)
                self.operations.append(op)

        self.generic_visit(node)


def parse_migration_source(source: str, file_path: str = "<string>") -> list[MigrationOperation]:
    """Parse Python migration source code into a list of MigrationOperation objects."""
    try:
        tree = ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        raise ValueError(f"Syntax error while parsing {file_path}: {exc}") from exc

    visitor = _MigrationVisitor(source)
    visitor.visit(tree)
    return visitor.operations


def parse_migration_file(path: Path) -> list[MigrationOperation]:
    """Read and parse an Alembic migration file from disk."""
    source = path.read_text(encoding="utf-8")
    return parse_migration_source(source, file_path=str(path))
