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

from scripts import linter_align_equals
from scripts.linter_align_equals import find_top_level_assignment_eq_index, lint_unaligned_equals


@pytest.fixture(autouse=True)
def clear_whitelist(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the repository whitelist out of temporary source trees."""
    monkeypatch.setattr(linter_align_equals, 'WHITELIST', {})


def test_align_keyword_arguments(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Report unaligned keyword arguments after positional arguments."""
    source = dedent('''\
        def emit_receiver_missed():
            _emit_receiver_event(packet_tracking_queue,
                                 PacketStatus.MISSED,
                                 timestamp,
                                 packet_number=packet_number,
                                 namespace=namespace)
        ''')
    path = tmp_path / 'packet_tracking.py'
    path.write_text(source)

    assert lint_unaligned_equals(tmp_path) == 2
    assert capsys.readouterr().out.splitlines() == [f'{path}:5', f'{path}:6']

    aligned_source = source.replace('packet_number=', 'packet_number = ').replace('namespace=', 'namespace     = ')
    path.write_text(aligned_source)

    assert lint_unaligned_equals(tmp_path) == 0
    assert capsys.readouterr().out == '\nalign_equals: OK\n'


def test_nested_keyword_arguments(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Check nested calls independently, including a keyword on the opening line."""
    source = dedent('''\
        render(item = résumé(short=1,
                             longer=2),
               mode = 'compact')
        ''')
    path = tmp_path / 'nested.py'
    path.write_text(source)

    assert lint_unaligned_equals(tmp_path) == 2
    assert capsys.readouterr().out.splitlines() == [f'{path}:1', f'{path}:2']


@pytest.mark.parametrize(('source', 'aligned'), [
    ('validate(data, min_length=1,\n         max_length=2)\n',
     'validate(data,\n         min_length=1,\n         max_length=2)\n'),
    ('validate(data,\n         min_length=1, max_length=2,\n         label="message")\n',
     'validate(data,\n         min_length = 1,\n         max_length = 2,\n         label      = "message")\n'),
])
def test_keyword_arguments_across_rows(tmp_path : Path,
                                       capsys   : pytest.CaptureFixture[str],
                                       source   : str,
                                       aligned  : str,
                                       ) -> None:
    """Report uneven columns in calls with mixed keyword layouts."""
    path = tmp_path / 'validate.py'
    path.write_text(source)
    last_line = len(source.splitlines())

    assert lint_unaligned_equals(tmp_path) == 2
    assert capsys.readouterr().out.splitlines() == [f'{path}:{last_line - 1}', f'{path}:{last_line}']

    path.write_text(aligned)
    assert lint_unaligned_equals(tmp_path) == 0


def test_other_keyword_layouts(tmp_path: Path) -> None:
    """Allow inline, compact aligned, and standalone keyword arguments."""
    source = dedent('''\
        render(item=1, longer=2)
        render(item,
               width=1, height=2)
        render(item=1,
               mode=2)
        render(options=dict(short=1, longer=2),
               timeout=30)
        render(item=1,
               **options)
        render(item=1)
        render(item
               = 1,
               mode  # contains an = sign
               = 2,
               timeout=30)
        ''')
    (tmp_path / 'clean.py').write_text(source)

    assert lint_unaligned_equals(tmp_path) == 0


def test_keyword_findings_use_file_whitelist(tmp_path    : Path,
                                            capsys      : pytest.CaptureFixture[str],
                                            monkeypatch : pytest.MonkeyPatch,
                                            ) -> None:
    """Apply the same line whitelist and stale-entry checks to keyword arguments."""
    path = tmp_path / 'call.py'
    path.write_text('render(\n    item=1,\n    timeout=30,\n)\n')
    monkeypatch.setattr(linter_align_equals, 'WHITELIST', {path.name: {'item=1,', 'mode=2,'}})

    assert lint_unaligned_equals(tmp_path) == 2
    assert capsys.readouterr().out.splitlines() == [
        f'{path}:3',
        f'{path}: whitelist entry not found: mode=2,',
    ]


def test_assignment_groups(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Keep assignment grids and keyword argument grids independent."""
    source = dedent('''\
        threshold : int = 0
        flagged : bool

        class Configuration:
            low  = 1
            high = 2

            async def configure(self):
                setting = 2
                settings = render(short=1,
                                  timeout=30)

                x  = 3
                very_long_setting = 4

                timeout  = 30
        mode = 2
        ''')
    path = tmp_path / 'settings.py'
    path.write_text(source)

    assert lint_unaligned_equals(tmp_path) == 5
    assert capsys.readouterr().out.splitlines() == [f'{path}:{line}' for line in (9, 10, 11, 13, 16)]


@pytest.mark.parametrize(('line', 'prefix'), [
    ('mapping[lookup(key=1)] = 2', 'mapping[lookup(key=1)] '),
    ("mapping['='] = 2", "mapping['='] "),
    ("mapping['it\\'s ='] = 2", "mapping['it\\'s ='] "),
    ('mapping["""key = value"""] = 2', 'mapping["""key = value"""] '),
    ("mapping[frozenset({'='})] = 2", "mapping[frozenset({'='})] "),
    ('left == right', None),
    ('left != right', None),
    ('left += right', None),
    ('if result := call():', None),
    ('flag : bool  # note = ignored', None),
    ("text = '''starts on this line", 'text '),
])
def test_assignment_operator(line: str, prefix: str | None) -> None:
    """Locate only the assignment operator among similar syntax and quoted text."""
    expected = len(prefix) if prefix is not None else None
    assert find_top_level_assignment_eq_index(line) == expected


def test_invalid_and_unreadable_sources(tmp_path: Path) -> None:
    """Continue checking other files when a source cannot be read or parsed."""
    (tmp_path / 'unreadable.py').mkdir()
    (tmp_path / 'invalid.py').write_text('assignment = (\n')
    (tmp_path / 'valid.py').write_text('render(\n    item=1,\n    timeout=30,\n)\n')

    assert lint_unaligned_equals(tmp_path) == 2


def test_script_exit_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Return a failure exit status when the source tree is missing whitelist entries."""
    script = Path(getfile(linter_align_equals))
    monkeypatch.setattr(Path, 'resolve', lambda self: tmp_path / 'scripts' / self.name)

    with pytest.raises(SystemExit) as exit_status:
        runpy.run_path(str(script), run_name='__main__')

    assert exit_status.value.code == 1
