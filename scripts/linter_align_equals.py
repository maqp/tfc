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

from pathlib import Path
from typing import Optional as O


NON_ASSIGN_LEFT_CHARS = set("=!<>:+-*/%&|^@")
MAX_DIFF              = 6
TABSIZE               = 4
LOCAL_ASSIGNMENT      = 'local'
DECLARATION           = 'declaration'

# Paths are relative to the scanned source root; only outer whitespace is ignored.
WHITELIST: dict[str, set[str]] = {
    'database/db_settings.py': {
        'self.allow_contact_requests         = BoolAllowContactRequests(True)',
    },
    'common/queues.py': {
        'self.from_txp_to_sxy_datagram_file_mcast                  = Queue()  # type: Queue[DatagramFileMulticast]',
        'self.from_cli_to_rxp_datagram_messages                    = Queue()  # type: Queue[DatagramIncomingMessage]',
    },
    'common/statics.py': {
        "MAX_NUMBER_OF_GROUPS              = 'max_number_of_groups'",
    },
    'backend/relay/onion_service_manager.py': {
        'self._service_ids[onion_address]  = service_id',
        'self._states[onion_address]       = OnionServiceState.ONLINE',
    },
    'backend/transmitter/key_exchanges/key_trust_level.py': {
        'EXISTING_KEX_STATUSES       = PUB_KEY_AUTH_KEX_STATUSES + PSK_KEX_STATUSES',
    },
    'backend/transmitter/files/file_traffic_masking.py': {
        'total_time  = len(self.window) * no_packets * avg_delay',
        'packet_data  = byte_padding(packet_data)',
    },
    'datagrams/tx_rp/file_multicast.py': {
        'MAX_FILE_RECIPIENTS         = SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX',
    },
}


def find_top_level_assignment_eq_index(line: str) -> O[int]:
    """Return the index of a top-level assignment operator in a source line."""
    paren = bracket = brace = 0
    i     = 0
    n     = len(line)

    in_str : O[str] = None
    triple          = False
    escaped         = False

    while i < n:
        ch = line[i]

        if in_str is None:
            if ch == "#":
                return None

            if   ch == '(': paren   += 1
            elif ch == ')': paren    = max(paren - 1, 0)
            elif ch == '[': bracket += 1
            elif ch == ']': bracket  = max(bracket - 1, 0)
            elif ch == '{': brace   += 1
            elif ch == '}': brace    = max(brace - 1, 0)
            elif ch in ("'", '"'):
                if i + 2 < n and line[i + 1] == ch and line[i + 2] == ch:
                    in_str = ch
                    triple = True
                    i += 2
                else:
                    in_str = ch
                    triple = False
            elif ch == '=' and paren == 0 and bracket == 0 and brace == 0:
                prev = line[i - 1] if i > 0     else ''
                nxt  = line[i + 1] if i + 1 < n else ''

                if prev == ':':
                    i += 1
                    continue
                if nxt == '=':
                    i += 1
                    continue
                if prev in NON_ASSIGN_LEFT_CHARS:
                    i += 1
                    continue

                return i
        else:
            if escaped:
                escaped = False
            elif ch == '\\':
                escaped = True
            else:
                if triple:
                    if (
                        ch == in_str
                        and i + 2 < n
                        and line[i + 1] == in_str
                        and line[i + 2] == in_str
                    ):
                        in_str = None
                        triple = False
                        i += 2
                elif ch == in_str:
                    in_str = None

        i += 1

    return None


def unaligned_keyword_lines(call: ast.Call, lines: list[str]) -> set[int]:
    """Find misaligned equals signs when a call's keywords span several rows."""
    if len(call.keywords) < 2:
        return set()

    keyword_lines  : set[int] = set()
    equals_columns : set[int] = set()

    for keyword in call.keywords:
        if keyword.arg is None:
            continue

        # AST columns count UTF-8 bytes. Alignment uses character columns.
        line   = lines[keyword.lineno - 1].encode()
        prefix = line[:keyword.col_offset].decode()
        name, equals, _ = line[keyword.col_offset:].decode().partition('=')

        # The delimiter may start on a later line, after a comment or line break.
        if not equals or not name.rstrip().isidentifier():
            continue

        keyword_lines.add(keyword.lineno)
        equals_columns.add(len((prefix + name).expandtabs(TABSIZE)))

    if len(keyword_lines) > 1 and len(equals_columns) > 1:
        return keyword_lines
    return set()


class EqualsLayoutVisitor(ast.NodeVisitor):
    """Collect assignment scopes and misaligned keyword argument lines."""

    def __init__(self, lines: list[str]) -> None:
        """Create empty maps for the source layout."""
        self.assignment_scopes          : dict[int, str] = {}
        self.annotated_assignment_lines : set[int]       = set()
        self.unaligned_keywords         : set[int]       = set()
        self._lines                                      = lines
        self._scope_stack               : list[str]      = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Visit assignments inside a synchronous function as runtime locals."""
        self._scope_stack.append(LOCAL_ASSIGNMENT)
        self.generic_visit(node)
        self._scope_stack.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Visit assignments inside an asynchronous function as runtime locals."""
        self._scope_stack.append(LOCAL_ASSIGNMENT)
        self.generic_visit(node)
        self._scope_stack.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Visit assignments in a class body as declarations."""
        self._scope_stack.append(DECLARATION)
        self.generic_visit(node)
        self._scope_stack.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        """Record the scope of a standard assignment statement."""
        self._record_assignment(node.lineno)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        """Record the scope of an annotated assignment statement."""
        self._record_assignment(node.lineno)
        self.annotated_assignment_lines.add(node.lineno)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        """Check each call's keyword arguments independently of nested calls."""
        self.unaligned_keywords.update(unaligned_keyword_lines(node, self._lines))
        self.generic_visit(node)

    def _record_assignment(self, line_number: int) -> None:
        """Record whether an assignment is local or a module/class declaration."""
        scope = self._scope_stack[-1] if self._scope_stack else DECLARATION
        self.assignment_scopes[line_number] = scope


def collect_equals_layout(source: str, lines: list[str]) -> EqualsLayoutVisitor:
    """Collect equals sign layout from a Python source file."""
    visitor = EqualsLayoutVisitor(lines)
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return visitor

    visitor.visit(tree)
    return visitor


def natural_assignment_eq_column(line: str, eq_index: int) -> int:
    """Return the equals column when the left side has one trailing space."""
    unpadded_left = line[:eq_index].rstrip()
    return len(f'{unpadded_left} '.expandtabs(TABSIZE))


def lint_unaligned_equals(root: Path) -> int:
    """Report equals sign alignment findings and missing whitelist entries."""
    findings = 0

    missing_whitelist = dict(WHITELIST)

    for py_file in root.rglob("*.py"):
        try:
            source = py_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        lines = source.split('\n')

        relative_path     = py_file.relative_to(root).as_posix()
        whitelisted_lines = WHITELIST.get(relative_path, set())
        if whitelisted_lines:
            missing_whitelist[relative_path] = whitelisted_lines - {line.strip() for line in lines}

        layout        = collect_equals_layout(source, lines)
        file_findings = set(layout.unaligned_keywords)

        run       : list[tuple[int, int, int, bool]] = []
        run_scope : O[str]                           = None

        def flush_run() -> None:
            """Report an assignment run whose layout does not match its width."""
            if not run:
                return

            if len(run) == 1:
                line_no_, actual, natural, _annotated = run[0]

                if actual != natural:
                    file_findings.add(line_no_)

                run.clear()
                return

            actual_columns  = [actual  for _, actual, _, _  in run]
            natural_columns = [natural for _, _, natural, _ in run]

            aligned_grid   = len(set(actual_columns)) == 1
            natural_spread = max(natural_columns) - min(natural_columns)

            # A consistently aligned assignment grid is always valid,
            # regardless of how different the left-hand-side lengths are.
            if aligned_grid:
                run.clear()
                return

            # Nearby assignments with similarly sized left-hand sides should
            # form an alignment grid.
            if natural_spread <= MAX_DIFF:
                for line_no_, _, _, _ in run:
                    file_findings.add(line_no_)

            # Widely differing assignments should use normal single-space
            # formatting instead of partial or inconsistent alignment.
            else:
                for line_no_, actual, natural, _ in run:
                    if actual != natural:
                        file_findings.add(line_no_)

            run.clear()

        for line_no, raw_line in enumerate(lines, start=1):
            scope = layout.assignment_scopes.get(line_no)

            if scope is None:
                flush_run()
                run_scope = None
                continue

            if run_scope is not None and scope != run_scope:
                flush_run()

            eq_index = find_top_level_assignment_eq_index(raw_line)

            if eq_index is None:
                flush_run()
                run_scope = None
                continue

            actual_column  = len(raw_line[:eq_index].expandtabs(TABSIZE))
            natural_column = natural_assignment_eq_column(raw_line, eq_index)
            annotated      = line_no in layout.annotated_assignment_lines

            run.append((line_no, actual_column, natural_column, annotated))
            run_scope = scope

        flush_run()

        for line_no in sorted(file_findings):
            if lines[line_no - 1].strip() not in whitelisted_lines:
                findings += 1
                print(f'{py_file}:{line_no}')

    for relative_path, missing_lines in sorted(missing_whitelist.items()):
        for content in sorted(missing_lines):
            findings += 1
            print(f'{root / relative_path}: whitelist entry not found: {content}')

    if findings == 0:
        print('\nalign_equals: OK')
    return findings


def run_linter_align_equals() -> int:
    """Run the linter."""
    project_root = Path(__file__).resolve().parents[1]
    return int(lint_unaligned_equals(project_root / 'src') != 0)


if __name__ == '__main__':
    raise SystemExit(run_linter_align_equals())
