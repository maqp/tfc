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

import runpy

from inspect import getfile
from pathlib import Path
from textwrap import dedent

import pytest

from scripts import linter_align_colons
from scripts.linter_align_colons import lint_unaligned_colons


def test_padded_branch_colons(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Report padding at the suite colon, including after a wrapped condition."""
    source = dedent('''\
        def route(π: str) -> str:
            if π :             return 'one'
            elif (
                π[1 : 2]
            ) :                return 'two'
            elif lambda n : n : return 'three'
            else :             return 'other'
        ''')
    path = tmp_path / 'branch.py'
    path.write_text(source)

    assert lint_unaligned_colons(tmp_path) == 4
    assert capsys.readouterr().out.splitlines() == [f'{path}:{line}' for line in (2, 5, 6, 7)]


def test_compact_annotations_and_inline_bodies(tmp_path: Path) -> None:
    """Allow inline annotations and padding after suite colons."""
    source = dedent('''\
        def route(value: str, mode: str, fallback: str) -> str:
            label: str = 'else :'

            other : str = fallback

            if value[1 : 2]:    return value
            elif lambda n : n: return mode
            else:              return other or label

        def render(item       : str,
                   *options   : str,
                   **settings : str,
                   ) -> None:
            pass

        def wrapped(first
                    : str,
                    second  # The delimiter wraps too.
                    : str) -> None:
            pass

        values = {'if test' : 'ignored'}
        ''')
    (tmp_path / 'clean.py').write_text(source)

    assert lint_unaligned_colons(tmp_path) == 0


def test_annotation_alignment(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Keep checking vertical annotation grids in assignments and signatures."""
    source = dedent('''\
        a : int = 0
        size : int = 0

        small : int = 0
        large : int = 0

        x: int = 0
        a_long_variable_name: int = 0

        y   : int = 0
        another_long_variable_name: int = 0

        def render(item: str,
                   *,
                   options: str) -> None:
            pass
        ''')
    path = tmp_path / 'annotations.py'
    path.write_text(source)

    assert lint_unaligned_colons(tmp_path) == 5
    assert capsys.readouterr().out.splitlines() == [f'{path}:{line}' for line in (1, 2, 10, 13, 15)]


def test_colon_lint_parse_failure(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Report a source file that Python cannot parse."""
    path = tmp_path / 'invalid.py'
    path.write_text('if unmatched(\n')

    assert lint_unaligned_colons(tmp_path) == 1
    assert capsys.readouterr().out.startswith(f'{path}: cannot check colons:')


def test_script_exit_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exit with a failing status when a branch colon has left padding."""
    source_root = tmp_path / 'src'
    source_root.mkdir()
    (source_root / 'branch.py').write_text('if enabled : show()\n')
    script = Path(getfile(linter_align_colons))
    monkeypatch.setattr(Path, 'resolve', lambda self: tmp_path / 'scripts' / self.name)

    with pytest.raises(SystemExit) as exit_status:
        runpy.run_path(str(script), run_name='__main__')

    assert exit_status.value.code == 1
