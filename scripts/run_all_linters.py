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

from scripts.linter_align_colons import run_linter_align_colons
from scripts.linter_align_equals import run_linter_align_equals
from scripts.linter_find_forward_references import run_linter_find_forward_references
from scripts.linter_find_whitespace import run_linter_find_whitespace
from scripts.linter_mypy import run_linter_mypy


def main() -> int:
    """Run all linters and return 1 when any linter reports findings."""
    statuses = (run_linter_align_equals(),
                run_linter_align_colons(),
                run_linter_find_forward_references(),
                run_linter_find_whitespace(),
                run_linter_mypy())
    return int(any(statuses))


if __name__ == '__main__':
    raise SystemExit(main())
