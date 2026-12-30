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
import importlib.util
import re
import subprocess
import sys

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional as O

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR      = PROJECT_ROOT / 'src'

STRICT_MODE       = True
HIERARCHY_PATH    = PROJECT_ROOT / 'file_hierarchy.txt'
REPORT_PATH       = PROJECT_ROOT / 'tracker_mypy.md'
MYPY_TARGETS      = ['src']
MYPY_FORMAT_FLAGS = ['--hide-error-context',
                     '--no-color-output',
                     '--no-pretty']

DIAGNOSTIC_RE = re.compile(
    r"^(?P<path>[^:\n]+\.py):(?P<line>\d+)(?::(?P<column>\d+))?: "
    r"(?P<severity>error|warning|note): (?P<message>.*)$"
)


@dataclass(frozen=True)
class Diagnostic:
    """A single mypy diagnostic line."""
    line     : int
    column   : O[int]
    severity : str
    message  : str


def ensure_mypy_is_available() -> None:
    """Fail early with a clear message if mypy is not installed."""
    if importlib.util.find_spec('mypy') is None:
        raise SystemExit('mypy is not installed for this interpreter. '
                         'Run this script with the project venv, for '
                         'example: `venv/bin/python scripts/linter_mypy.py`.')


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Build File Hierarchy                            │
# └───────────────────────────────────────────────────────────────────────────┘

def iter_python_files() -> list[Path]:
    """Return all Python files under src/ in deterministic order."""
    return sorted(SRC_DIR.rglob('*.py'))


def module_name_for_path(path: Path) -> str:
    """Convert a project file path into its importable module name."""
    relative = path.relative_to(PROJECT_ROOT)
    if path.name == '__init__.py':
        return '.'.join(relative.parent.parts)
    return '.'.join(relative.with_suffix('').parts)


def build_module_index(paths: list[Path]) -> dict[str, str]:
    """Map module names to project-relative file paths."""
    return {module_name_for_path(path): path.relative_to(PROJECT_ROOT).as_posix()
            for path in paths}


def resolve_relative_module(current_module : str,
                            is_package     : bool,
                            module         : O[str],
                            level          : int
                            ) -> O[str]:
    """Resolve a relative import into an absolute module name."""
    if level == 0:
        return module

    package_parts = current_module.split('.') if is_package else current_module.split('.')[:-1]
    trim = level - 1
    if trim > len(package_parts):
        return None

    base_parts = package_parts[:len(package_parts) - trim]
    if module:
        base_parts.extend(module.split('.'))
    return '.'.join(base_parts) if base_parts else None


def resolve_import_targets(node           : ast.AST,
                           current_module : str,
                           is_package     : bool,
                           module_to_path : dict[str, str]
                           ) -> set[str]:
    """Resolve internal import targets referenced by an AST import node."""
    targets: set[str] = set()

    if isinstance(node, ast.Import):
        for alias in node.names:
            if alias.name.startswith('src'):
                target_path = module_to_path.get(alias.name)
                if target_path is not None:
                    targets.add(target_path)
        return targets

    if not isinstance(node, ast.ImportFrom):
        return targets

    base_module = resolve_relative_module(current_module, is_package, node.module, node.level)
    if base_module is None or not base_module.startswith('src'):
        return targets

    base_target = module_to_path.get(base_module)
    for alias in node.names:
        if alias.name == '*':
            if base_target is not None:
                targets.add(base_target)
            continue

        candidate_target = module_to_path.get(f'{base_module}.{alias.name}')
        if candidate_target is not None:
            targets.add(candidate_target)
        elif base_target is not None:
            targets.add(base_target)

    return targets


def build_dependency_graph(paths          : list[Path],
                           module_to_path : dict[str, str]
                           ) -> dict[str, set[str]]:
    """Build an internal project import graph keyed by project-relative paths."""
    graph: dict[str, set[str]] = {}
    for path in paths:
        relative_path  = path.relative_to(PROJECT_ROOT).as_posix()
        current_module = module_name_for_path(path)
        is_package     = path.name == '__init__.py'
        tree           = ast.parse(path.read_text(), filename=str(path))

        dependencies: set[str] = set()
        for node in ast.walk(tree):
            dependencies.update(resolve_import_targets(node, current_module, is_package, module_to_path))
        dependencies.discard(relative_path)
        graph[relative_path] = dependencies
    return graph


def tarjans_scc(graph: dict[str, set[str]]) -> list[list[str]]:
    """Return strongly connected components of the graph."""
    index                        = 0
    indices    : dict[str, int]  = {}
    low_links  : dict[str, int]  = {}
    stack      : list[str]       = []
    on_stack   : set[str]        = set()
    components : list[list[str]] = []

    def strong_connect(node_: str) -> None:
        """Depth-first Tarjan step for one graph node."""
        nonlocal index
        indices[node_]   = index
        low_links[node_] = index

        index += 1
        stack.append(node_)
        on_stack.add(node_)

        for neighbor in graph[node_]:
            if neighbor not in indices:
                strong_connect(neighbor)
                low_links[node_] = min(low_links[node_], low_links[neighbor])
            elif neighbor in on_stack:
                low_links[node_] = min(low_links[node_], indices[neighbor])

        if low_links[node_] != indices[node_]:
            return

        component: list[str] = []
        while True:
            member = stack.pop()
            on_stack.remove(member)
            component.append(member)
            if member == node_:
                break
        components.append(sorted(component))

    for node in sorted(graph):
        if node not in indices:
            strong_connect(node)
    return components


def build_layers(graph: dict[str, set[str]]) -> dict[str, int]:
    """Assign a dependency layer to each file, collapsing cycles first."""
    components      = tarjans_scc(graph)
    component_index = {path: index for index, component in enumerate(components) for path in component}

    component_deps: dict[int, set[int]] = defaultdict(set)

    for node, dependencies in graph.items():
        src_component = component_index[node]
        for dependency in dependencies:
            dst_component = component_index[dependency]
            if src_component != dst_component:
                component_deps[src_component].add(dst_component)

    component_layer: dict[int, int] = {}

    def get_layer(component_id_: int) -> int:
        """Recursively compute the dependency layer of one SCC."""
        if component_id_ in component_layer:
            return component_layer[component_id_]

        dependencies_ = component_deps.get(component_id_, set())
        layer = 1 + max(get_layer(dependency_) for dependency_ in dependencies_) if dependencies_ else 0
        component_layer[component_id_] = layer
        return layer

    for component_id in range(len(components)):
        get_layer(component_id)

    return {path: component_layer[component_index[path]] for path in graph}


def write_hierarchy(path_to_layer: dict[str, int], output_path: Path) -> None:
    """Write the hierarchy to a text file."""
    lines = ['# Generated by scripts/linter_mypy.py', '# layer<TAB>path']
    for path in sorted(path_to_layer, key=lambda path_: (path_to_layer[path_], path_)):
        lines.append(f'{path_to_layer[path]}\t{path}')
    output_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')


def build_hierarchy() -> dict[str, int]:
    """Rebuild the dependency-layer map and refresh file_hierarchy.txt."""
    paths          = iter_python_files()
    module_to_path = build_module_index(paths)
    graph          = build_dependency_graph(paths, module_to_path)
    path_to_layer  = build_layers(graph)
    write_hierarchy(path_to_layer, HIERARCHY_PATH)
    return path_to_layer


def run_mypy(strict: bool) -> tuple[str, int]:
    """Run mypy and return its stdout and exit status."""
    command = [sys.executable, '-m', 'mypy', *MYPY_TARGETS]
    if strict:
        command.append('--strict')
    command.extend(MYPY_FORMAT_FLAGS)

    result = subprocess.run(command,
                            cwd            = PROJECT_ROOT,
                            capture_output = True,
                            text           = True)

    if result.returncode in {0, 1}:
        return result.stdout, result.returncode

    message = result.stderr.strip() or result.stdout.strip() or 'mypy failed without output'
    raise SystemExit(message)


def collect_file_diagnostics(mypy_output: str) -> dict[str, list[Diagnostic]]:
    """Collect diagnostics per file from mypy output."""
    diagnostics_by_file: dict[str, list[Diagnostic]] = defaultdict(list)

    for line in mypy_output.splitlines():
        match = DIAGNOSTIC_RE.match(line)
        if match is None:
            continue

        path = Path(match.group('path')).as_posix()
        diagnostics_by_file[path].append(
            Diagnostic(line     = int(match.group('line')),
                       column   = int(match.group('column')) if match.group('column') else None,
                       severity = match.group('severity'),
                       message  = match.group('message')))

    return diagnostics_by_file


def count_diagnostics(diagnostics: list[Diagnostic]) -> Counter[str]:
    """Count diagnostic severities for one file."""
    return Counter(diagnostic.severity for diagnostic in diagnostics)


def format_counts(counts: Counter[str]) -> str:
    """Render the per-file diagnostic counts."""
    parts: list[str] = []

    error_count   = counts.get("error", 0)
    warning_count = counts.get("warning", 0)
    note_count    = counts.get("note", 0)

    if error_count:
        label = 'error' if error_count == 1 else 'errors'
        parts.append(f'{error_count} {label}')
    if warning_count:
        label = 'warning' if warning_count == 1 else 'warnings'
        parts.append(f'{warning_count} {label}')
    if note_count:
        label = 'note' if note_count == 1 else 'notes'
        parts.append(f'{note_count} {label}')

    return ', '.join(parts) if parts else '0 diagnostics'


def format_diagnostic(diagnostic: Diagnostic) -> str:
    """Render a single diagnostic entry."""
    location = f'L{diagnostic.line}'
    if diagnostic.column is not None:
        location += f':C{diagnostic.column}'
    return f'`{location}` {diagnostic.severity}: {diagnostic.message}'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Sort Warnings                                │
# └───────────────────────────────────────────────────────────────────────────┘

def build_todo_markdown(path_to_layer       : dict[str, int],
                        diagnostics_by_file : dict[str, list[Diagnostic]]
                        ) -> str:
    """Build the markdown to do grouped by dependency layer."""
    counts_by_file = {
        path: count_diagnostics(diagnostics)
        for path, diagnostics in diagnostics_by_file.items()
    }
    lines = [
        "# Mypy TODO",
        "",
        f"- Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"- Mode: {'strict' if STRICT_MODE else 'default'}",
        f"- Command: `{sys.executable} -m mypy {' '.join(MYPY_TARGETS)}{' --strict' if STRICT_MODE else ''}`",
        f"- Files with diagnostics: {len(diagnostics_by_file)}",
        (
            "- Primary diagnostics: "
            f"{sum(counts.get('error', 0) + counts.get('warning', 0) for counts in counts_by_file.values())}"
        ),
        f"- Notes: {sum(counts.get('note', 0) for counts in counts_by_file.values())}",
        "",
    ]

    layered_paths: dict[int, list[str]] = defaultdict(list)
    unknown_paths: list[str] = []

    for path in sorted(diagnostics_by_file):
        layer = path_to_layer.get(path)
        if layer is None:
            unknown_paths.append(path)
            continue
        layered_paths[layer].append(path)

    if not diagnostics_by_file:
        lines.append("No remaining mypy diagnostics.")
        return "\n".join(lines) + "\n"

    for layer in sorted(layered_paths):
        lines.append(f"## Layer {layer}")
        lines.append("")
        for path in layered_paths[layer]:
            lines.append(f"- [ ] `{path}` ({format_counts(counts_by_file[path])})")
            for diagnostic in diagnostics_by_file[path]:
                lines.append(f"  - {format_diagnostic(diagnostic)}")
        lines.append("")

    if unknown_paths:
        lines.append("## Unlayered")
        lines.append("")
        for path in unknown_paths:
            lines.append(f"- [ ] `{path}` ({format_counts(counts_by_file[path])})")
            for diagnostic in diagnostics_by_file[path]:
                lines.append(f"  - {format_diagnostic(diagnostic)}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def run_linter_mypy() -> int:
    """Report a clean run or write and print mypy diagnostics by dependency layer."""
    ensure_mypy_is_available()

    mypy_output, exit_code = run_mypy(strict=STRICT_MODE)
    diagnostics_by_file    = collect_file_diagnostics(mypy_output)

    if not diagnostics_by_file:
        if exit_code != 0:
            raise SystemExit(mypy_output.strip() or 'mypy failed without parseable diagnostics')
        print(f'\nmypy linter (Strict={STRICT_MODE}): OK')
        return 0

    path_to_layer = build_hierarchy()

    try:
        report = build_todo_markdown(path_to_layer, diagnostics_by_file)
        REPORT_PATH.write_text(report, encoding='utf-8')
        print(report, end='', file=sys.stderr)
    finally:
        HIERARCHY_PATH.unlink(missing_ok=True)

    return 1


if __name__ == "__main__":
    raise SystemExit(run_linter_mypy())
