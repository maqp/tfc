#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
TFC - Onion-routed, endpoint secure messaging system
Copyright (C) 2013-2027  Markus Ottela

This file is part of TFC.

TFC is free software: you can redistribute it and/or modify it under the terms
of the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version.

TFC is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with TFC. If not, see <https://www.gnu.org/licenses/>.
"""

import ast
import builtins

from pathlib import Path
from typing import Optional as O


NON_GENERIC_FACTORIES = {'multiprocessing.Queue', 'multiprocessing.SimpleQueue'}


class AnnotationChecker(ast.NodeVisitor):
    """Check import-time annotations without importing or executing source files.

    Follow module and class definition order, excluding TYPE_CHECKING branches.
    Function bodies are not executed at import time, so their local annotations
    and nested definitions are outside the safety check. Their name uses still
    retain imports needed by executable code. Ordinary conditional imports are
    assumed available; this is not a general Python control-flow analyzer.
    """

    def __init__(self, *, postponed: bool) -> None:
        """Initialize the runtime names visible while traversing definitions."""
        self.postponed       : bool                  = postponed
        self.problems        : list[tuple[int, str]] = []
        self.module_names    : dict[str, str]        = dict.fromkeys(dir(builtins), '')
        self.class_names     : O[dict[str, str]]     = None
        self.runtime_imports : dict[str, int]        = {}

    def imported_name(self, node: ast.expr) -> O[str]:
        """Resolve an imported name or attribute through its local alias."""
        if isinstance(node, ast.Name):
            if self.class_names is not None and node.id in self.class_names:
                return self.class_names[node.id]
            return self.module_names.get(node.id)
        if isinstance(node, ast.Attribute):
            parent = self.imported_name(node.value)
            if parent:
                return f'{parent}.{node.attr}'
        return None

    def bind_name(self, name: str, imported_name: str) -> None:
        """Record a runtime binding in the current module or class namespace."""
        names = self.module_names if self.class_names is None else self.class_names
        names[name] = imported_name

    def bind_target(self, target: ast.expr) -> None:
        """Record names introduced by assignments or unpacking."""
        if isinstance(target, ast.Name):
            self.bind_name(target.id, '')
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                self.bind_target(item)
        elif isinstance(target, ast.Starred):
            self.bind_target(target.value)

    def check_annotation(self, annotation: O[ast.expr]) -> None:
        """Report unavailable names and unsupported factory subscripts."""
        if annotation is None or self.postponed:
            return
        for node in ast.walk(annotation):
            if isinstance(node, ast.Name) and self.imported_name(node) is None:
                message = f"Quote annotation: '{node.id}' is unavailable at definition time."
                self.problems.append((node.lineno, message))
            elif isinstance(node, ast.Subscript) and self.imported_name(node.value) in NON_GENERIC_FACTORIES:
                message = f'Quote annotation: {ast.unparse(node.value)} cannot be subscripted at runtime.'
                self.problems.append((node.lineno, message))

    def visit_Import(self, node: ast.Import) -> None:
        """Record module imports, including aliases and dotted imports."""
        for alias in node.names:
            name   = alias.asname or alias.name.split('.')[0]
            target = alias.name if alias.asname else name
            self.bind_name(name, target)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """Record imported symbols under their local names."""
        for alias in node.names:
            name = alias.asname or alias.name
            self.bind_name(name, f'{node.module}.{alias.name}')
            if self.class_names is None and node.module is not None and node.module.startswith('src.'):
                self.runtime_imports[name] = node.lineno

    def visit_If(self, node: ast.If) -> None:
        """Exclude imports and definitions guarded by typing.TYPE_CHECKING."""
        if self.imported_name(node.test) == 'typing.TYPE_CHECKING':
            for statement in node.orelse:
                self.visit(statement)
        else:
            self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        """Record assigned names without evaluating their values."""
        for target in node.targets:
            self.bind_target(target)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        """Check module and class variable annotations that Python evaluates."""
        if node.value is not None:
            self.bind_target(node.target)
        if node.simple:
            self.check_annotation(node.annotation)

    def visit_For(self, node: ast.For) -> None:
        """Record loop targets before traversing module or class loop bodies."""
        self.bind_target(node.target)
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Bind a class only after its body has finished defining its members."""
        outer_class_names = self.class_names
        self.class_names  = {}
        for statement in node.body:
            self.visit(statement)
        self.class_names = outer_class_names
        self.bind_name(node.name, '')

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Check complete signatures, including keyword-only and variadic args."""
        args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        for arg in args:
            self.check_annotation(arg.annotation)
        for variadic_arg in (node.args.vararg, node.args.kwarg):
            if variadic_arg is not None:
                self.check_annotation(variadic_arg.annotation)
        self.check_annotation(node.returns)
        self.bind_name(node.name, '')

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Check async signatures using the same rules as synchronous ones."""
        self.visit_FunctionDef(node)

    def quoted_annotation_names(self,
                                node   : ast.AST,
                                *,
                                quoted : bool,
                                ) -> set[str]:
        """Read names inside forward-reference strings, excluding literal metadata."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                expression = ast.parse(node.value, mode='eval')
            except SyntaxError:
                return set()
            return self.quoted_annotation_names(expression.body, quoted=True)
        if isinstance(node, ast.Name):
            return {node.id} if quoted else set()
        if isinstance(node, ast.Subscript):
            annotation_type = self.imported_name(node.value)
            if annotation_type == 'typing.Literal':
                return set()
            if annotation_type == 'typing.Annotated' and isinstance(node.slice, ast.Tuple):
                return self.quoted_annotation_names(node.slice.elts[0], quoted=quoted)
        names: set[str] = set()
        for child in ast.iter_child_nodes(node):
            names.update(self.quoted_annotation_names(child, quoted=quoted))
        return names

    def check_runtime_forward_imports(self, tree: ast.Module) -> None:
        """Report project imports needed only by quoted annotations.

        Keep imports used by executable code or unquoted annotations. Moving
        those imports under TYPE_CHECKING could otherwise introduce failures.
        """
        guarded_nodes: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.If) and self.imported_name(node.test) == 'typing.TYPE_CHECKING':
                for statement in node.body:
                    guarded_nodes.update(id(child) for child in ast.walk(statement))

        runtime_names: set[str] = set()
        quoted_names: set[str] = set()
        for node in ast.walk(tree):
            if id(node) in guarded_nodes:
                continue
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                runtime_names.add(node.id)
            annotation: O[ast.expr] = None
            if isinstance(node, (ast.arg, ast.AnnAssign)):
                annotation = node.annotation
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                annotation = node.returns
            if annotation is not None:
                quoted_names.update(self.quoted_annotation_names(annotation, quoted=False))

        for name, line in self.runtime_imports.items():
            if name in quoted_names and name not in runtime_names:
                message = f"Move import '{name}' under TYPE_CHECKING: it is used only by quoted annotations."
                self.problems.append((line, message))


def find_annotation_problems(source: str) -> list[tuple[int, str]]:
    """Find unsafe annotations and project imports used only by forward references."""
    tree = ast.parse(source)
    postponed = any(isinstance(node, ast.ImportFrom) and node.module == '__future__'
                    and any(alias.name == 'annotations' for alias in node.names) for node in tree.body)
    checker = AnnotationChecker(postponed=postponed)
    checker.visit(tree)
    checker.check_runtime_forward_imports(tree)
    return checker.problems


def lint_forward_references(root: Path) -> int:
    """Scan Python source files and print each annotation or syntax problem."""
    findings = 0
    for path in sorted(root.rglob('*.py')):
        try:
            problems = find_annotation_problems(path.read_text())
        except SyntaxError as error:
            problems = [(error.lineno or 1, f'Syntax error: {error.msg}')]
        for line, message in problems:
            findings += 1
            print(f'{path}:{line}: {message}')
    return findings


def run_linter_find_forward_references() -> int:
    """Scan this checkout and return the linter status."""
    project_root = Path(__file__).resolve().parents[1]
    if lint_forward_references(project_root / 'src'):
        return 1
    print('\nfind_forward_references: OK')
    return 0


if __name__ == '__main__':
    raise SystemExit(run_linter_find_forward_references())
