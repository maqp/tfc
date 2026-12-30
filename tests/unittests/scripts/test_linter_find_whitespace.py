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

from contextlib import redirect_stdout
from inspect import getfile
from io import StringIO
from pathlib import Path
from textwrap import dedent
from unittest.mock import patch

import pytest

from scripts import linter_find_whitespace
from scripts.linter_find_whitespace import find_extra_whitespace, lint_whitespace


def test_aligned_assignments() -> None:
    """Report shared left padding and extra right padding in consecutive assignments."""
    source = dedent("""\
        class PacketDirection:
            TX_TO_RELAY          = 'tx_to_relay'
            RELAY_TO_DESTINATION = 'relay_to_destination'

        class PacketStatus:
            QUEUED        = 'Queued'
            RESENDING     = 'Resending'
            BLOCKED       = 'Blocked by'

        class PacketTrafficDirection:
            TO   = 'To'
            FROM =  'From'
        """)

    assert find_extra_whitespace(source) == [
        (6, 19, "Extra whitespace before aligned '=' on lines 6-8 (4 to remove)"),
        (12, 10, "Extra whitespace after aligned '=' (1 to remove)"),
    ]


def test_aligned_annotations() -> None:
    """Report both sides of annotation colons independently of default equals."""
    source = dedent("""\
        short     :  int = 1
        longer    : str = 'x'
        """)
    assert find_extra_whitespace(source) == [
        (1, 11, "Extra whitespace after aligned ':' (1 to remove)"),
        (1, 11, "Extra whitespace before aligned ':' on lines 1-2 (3 to remove)"),
    ]


def test_signature_separators() -> None:
    """Use the full signature for left padding and adjacent rows for right padding."""
    source = dedent("""\
        def render(longest : str = 'name',
                   *,
                   code    : int =  1,
                   # Title setting
                   title   : str = 'test',
                   ) -> None:
            pass

        def wrapped(first
                    : str,
                    second
                    : int,
                    ) -> None:
            pass
        """)
    assert find_extra_whitespace(source) == []


def test_parameter_colons() -> None:
    """Find extra padding before and after annotated parameter colons."""
    source = dedent("""\
        def render(π       :  int,
                   longer  : (str),
                   ) -> None:
            pass
        """)
    assert find_extra_whitespace(source) == [
        (1, 20, "Extra whitespace after aligned ':' (1 to remove)"),
        (1, 20, "Extra whitespace before aligned ':' on lines 1-2 (1 to remove)"),
    ]


def test_control_flow_colons() -> None:
    """Allow aligned inline case bodies and other suites."""
    source = dedent("""\
        def convert(setting):
            match setting:
                case TFCSettingKey.OSK_FONT_SIZE:           return IntOskFontSize(value)
                case TFCSettingKey.MAX_FILE_SIZE:           return IntMaxFileSize(value)

            if setting is None   :   return None
            elif setting is True :   return True
        """)
    assert find_extra_whitespace(source) == []


def test_unrelated_operators() -> None:
    """Ignore isolated and unaligned operators, nested grids, and text."""
    source = dedent("""\
        first =  1
        second =  2

        text = '''
        fake   =  1
        fake   =  2
        '''
        # fake   =  1
        # fake   =  2
        assert first ==  1
        assert first ==  2
        assert (item :=  1)
        assert (item :=  2)

        items[1:   2,
              3:   4]
        funcs = (lambda a:   a,
                 lambda b:   b)

        def run():
            options = outer(key =  inner(
                                a =  1
                            ))
            other   = '{} =  {}'.format('a', 'b')
        """)
    assert find_extra_whitespace(source) == []


def test_dictionary_values() -> None:
    """Keep wrapped dictionary keys in the grid and count only the padding."""
    source = dedent("""\
        entries = {
            'á'    :  # This value wraps
                1,
            'long' :  2,
            'b'    : 'a\tb',
            **extra,
            **{key: value for key, value in defaults},
        }
        """)
    assert find_extra_whitespace(source) == [(4, 12, "Extra whitespace after aligned ':' (1 to remove)")]


def test_lint_whitespace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Report locations and parse failures and print a success message for clean files."""
    monkeypatch.setattr(linter_find_whitespace, 'WHITELIST', {})
    (tmp_path / 'clean.py').write_text('a = 1\n')
    with StringIO() as output, redirect_stdout(output):
        assert lint_whitespace(tmp_path) == 0
        assert output.getvalue() == '\nfind_whitespace: OK\n'

    padded = tmp_path / 'padded.py'
    broken = tmp_path / 'syntax_error.py'
    padded.write_text('a =  1\nb = 2\n')
    broken.write_text('a = (\n')

    with StringIO() as output, redirect_stdout(output):
        assert lint_whitespace(tmp_path) == 2
        diagnostics = output.getvalue()

    assert f'{padded}:1:3: Extra whitespace after aligned' in diagnostics
    assert f'{broken}: cannot check whitespace:' in diagnostics


def test_whitelist_applies_to_one_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Suppress either side of either operator only in the whitelisted file."""
    source = dedent("""\
        def configure():
            a  =  1
            b  = 2

            a  :  int
            b  : str
        """)
    whitelisted = tmp_path / 'allowed' / 'settings.py'
    other       = tmp_path / 'settings.py'
    whitelisted.parent.mkdir()
    whitelisted.write_text(source)
    other.write_text(source)
    monkeypatch.setattr(linter_find_whitespace, 'WHITELIST', {
        'allowed/settings.py': {'a  =  1', 'a  :  int'},
    })

    with StringIO() as output, redirect_stdout(output):
        assert lint_whitespace(tmp_path) == 4
        diagnostics = output.getvalue().splitlines()

    assert all(line.startswith(f'{other}:') for line in diagnostics)


def test_whitelist_reports_changed_lines_and_missing_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Report stale entries and still flag padding on the changed line."""
    changed = tmp_path / 'changed.py'
    missing = tmp_path / 'missing.py'
    changed.write_text('item =   1\nnext = 2\n')
    monkeypatch.setattr(linter_find_whitespace, 'WHITELIST', {
        changed.name: {'item =  1'},
        missing.name: {'item =  2'},
    })

    with StringIO() as output, redirect_stdout(output):
        assert lint_whitespace(tmp_path) == 3
        assert output.getvalue().splitlines() == [
            f"{changed}:1:6: Extra whitespace after aligned '=' (2 to remove)",
            f'{changed}: whitelist entry not found: item =  1',
            f'{missing}: whitelist entry not found: item =  2',
        ]


def test_script_exit_status(tmp_path: Path) -> None:
    """Return zero for clean sources and one when the command finds extra padding."""
    source_root = tmp_path / 'src'
    source      = source_root / 'assignments.py'
    script      = Path(getfile(linter_find_whitespace)).resolve()
    resolve     = Path.resolve
    source_root.mkdir()

    def resolve_script(path: Path) -> Path:
        """Point the linter at the temporary source tree."""
        if path == script:
            return tmp_path / 'scripts' / script.name
        return resolve(path)

    # Keep the bundled whitelist entries present without adding Python operators.
    for relative_path, lines in linter_find_whitespace.WHITELIST.items():
        fixture_path = source_root / relative_path
        fixture_path.parent.mkdir(parents=True, exist_ok=True)
        fixture_path.write_text('"""\n' + '\n'.join(sorted(lines)) + '\n"""\n')

    for code, status in [('a = 1\n', 0), ('a  = 1\nb  = 2\n', 1)]:
        source.write_text(code)
        with patch.object(Path, 'resolve', resolve_script), pytest.raises(SystemExit) as exit_status:
            runpy.run_path(str(script), run_name='__main__')

        assert exit_status.value.code == status
