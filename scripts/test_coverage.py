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

import argparse
import json
import os
import subprocess
import sys
import unittest

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Optional as O

_checks = unittest.TestCase()

SEPARATE_DIRS: bool = False

INCLUDE_100_PCT_FILES_IN_REPORT = False


PROJECT_ROOT   = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = PROJECT_ROOT / 'coverage_report.txt'
SOURCE_ROOT    = PROJECT_ROOT / 'src'
TEST_ROOT      = PROJECT_ROOT / 'tests' / 'unittests'


@dataclass(frozen=True)
class CoverageResult:
    """Store the coverage report entry for one source file."""
    source_path   : Path
    coverage      : str
    fully_covered : bool = False


@dataclass(frozen=True)
class CoveragePair:
    """Identify one exact mirrored test/source pair in the report."""
    result_index : int
    source_path  : Path
    test_path    : Path


def parse_arguments(arguments: O[Sequence[str]] = None) -> argparse.Namespace:
    """Parse optional source filters and test-runner settings."""
    parser = argparse.ArgumentParser(description='Measure each mirrored unit-test file against its source module.')
    parser.add_argument('--source',
                        action  = 'append',
                        metavar = 'PATH',
                        help    = 'Only report this source path; may be supplied more than once.')
    parser.add_argument('--no-branch',
                        action = 'store_true',
                        help   = 'Report line coverage only.')
    parser.add_argument('--progress',
                        action = 'store_true',
                        help   = 'Print pairwise test progress to stderr.')
    parser.add_argument('--output',
                        type    = Path,
                        default = DEFAULT_OUTPUT,
                        metavar = 'PATH',
                        help    = f'Write the table here (default: {DEFAULT_OUTPUT.name} in the project root).')
    parser.add_argument('--python',
                        metavar = 'PATH',
                        help    = 'Run pytest with this interpreter (default: prefer the project venv).')
    return parser.parse_args(arguments)


def directory_first_source_files(directory: Path) -> list[Path]:
    """Return child-directory sources before files directly in ``directory``."""
    entries     = sorted(directory.iterdir(), key=lambda path: path.name)
    directories = [path for path in entries if path.is_dir() and not path.is_symlink()]
    files       = [path for path in entries if path.is_file() and path.suffix == '.py' and path.name != '__init__.py']

    source_paths: list[Path] = []
    for child_directory in directories:
        source_paths.extend(directory_first_source_files(child_directory))
    source_paths.extend(files)
    return source_paths


def source_files(source_filters: O[list[str]]) -> list[Path]:
    """Return non-package source files in directory-first order."""
    files = directory_first_source_files(SOURCE_ROOT)
    if source_filters is None:
        return files

    requested = {Path(path).resolve() for path in source_filters}
    return [path for path in files if path.resolve() in requested]


def matching_test_file(source_path: Path) -> Path:
    """Map ``src/gui/a/b/foo.py`` to ``tests/unittests/gui/a/b/test_foo.py``."""
    relative_source = source_path.relative_to(SOURCE_ROOT)
    return TEST_ROOT / relative_source.parent / f'test_{relative_source.name}'


def coverage_plan(sources: list[Path]) -> tuple[list[CoverageResult], list[CoveragePair]]:
    """Build report rows and the exact test/source pairs that require pytest runs."""
    results : list[CoverageResult] = []
    pairs   : list[CoveragePair]   = []

    for source_path in sources:
        relative_source = source_path.relative_to(PROJECT_ROOT)
        test_path       = matching_test_file(source_path)
        if test_path.is_file():
            coverage = 'PENDING'
            pairs.append(CoveragePair(len(results), source_path, test_path))
        else:
            coverage = 'NO MATCHING TEST'
        results.append(CoverageResult(relative_source, coverage))

    return results, pairs


def module_name(source_path: Path) -> str:
    """Return the import name used to restrict coverage to one source file."""
    relative_source = source_path.relative_to(PROJECT_ROOT).with_suffix('')
    return '.'.join(relative_source.parts)


def coverage_interpreter() -> str:
    """Use the project's virtual environment when it exists."""
    project_interpreter = PROJECT_ROOT / 'venv' / 'bin' / 'python'
    if project_interpreter.is_file():
        return str(project_interpreter)
    return sys.executable


def coverage_summary(report_path: Path, relative_source: Path) -> O[float]:
    """Read coverage.py's aggregate percentage for one source file."""
    with report_path.open(encoding='utf-8') as report_file:
        report = json.load(report_file)

    summary = report.get('files', {}).get(relative_source.as_posix(), {}).get('summary')
    if summary is None:
        return None

    return float(summary['percent_covered'])


def run_pair(source_path : Path,
             test_path   : Path,
             report_path : Path,
             interpreter : str,
             *,
             include_branch : bool,
             ) -> CoverageResult:
    """Run one mirrored test file and return its coverage result."""
    coverage_args = [f'--cov={module_name(source_path)}',
                     f'--cov-report=json:{report_path}']
    if include_branch:
        coverage_args.append('--cov-branch')

    command = [interpreter,
               '-m',
               'pytest',
               '-q',
               '--disable-warnings',
               *coverage_args,
               str(test_path.relative_to(PROJECT_ROOT))]

    data_path   = report_path.with_suffix('.coverage')
    environment = os.environ | {'COVERAGE_FILE'   : str(data_path),
                                'QT_QPA_PLATFORM' : 'offscreen'}

    completed = subprocess.run(command,
                               cwd            = PROJECT_ROOT,
                               env            = environment,
                               capture_output = True,
                               text           = True)

    relative_source = source_path.relative_to(PROJECT_ROOT)
    if not report_path.is_file():
        coverage = 'TEST FAILED' if completed.returncode else 'NO COVERAGE DATA'
        return CoverageResult(relative_source, coverage)

    percent_covered = coverage_summary(report_path, relative_source)
    coverage        = 'NO COVERAGE DATA' if percent_covered is None else f'{percent_covered:.1f}%'
    if completed.returncode:
        return CoverageResult(relative_source, f'TEST FAILED ({coverage})')
    return CoverageResult(relative_source, coverage, fully_covered=percent_covered == 100.0)


def render_table(results: list[CoverageResult]) -> str:
    """Render a two-column table without truncating source paths."""
    results = [result for result in results if INCLUDE_100_PCT_FILES_IN_REPORT or not result.fully_covered]

    source_header   = 'Source file'
    coverage_header = 'Dedicated test coverage'
    source_width    = max([len(source_header)]   + [len(str(result.source_path)) for result in results])
    coverage_width  = max([len(coverage_header)] + [len(result.coverage)         for result in results])
    separator       = f'+-{'-' * source_width}-+-{'-' * coverage_width}-+'

    lines = [separator,
             f'| {source_header:<{source_width}} | {coverage_header:<{coverage_width}} |',
             separator]

    previous_directory: O[Path] = None

    for result in results:
        current_directory = result.source_path.parent

        if (SEPARATE_DIRS
                and previous_directory is not None
                and current_directory != previous_directory):
            lines.append(f'| {"":<{source_width}} | {"":<{coverage_width}} |')

        lines.append(
            f'| {result.source_path!s:<{source_width}} | {result.coverage:<{coverage_width}} |'
        )
        previous_directory = current_directory

    lines.append(separator)
    return '\n'.join(lines) + '\n'


def write_table(output_path: Path, results: list[CoverageResult]) -> None:
    """Persist the current table so partial findings survive a long scan."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_table(results), encoding='utf-8')


def resolve_output_path(output_argument: Path) -> Path:
    """Resolve the report path relative to the project and create its directory."""
    expanded_argument = output_argument.expanduser()
    if expanded_argument.is_absolute():
        output_path = expanded_argument
    else:
        output_path = PROJECT_ROOT / expanded_argument
    return output_path.resolve()


def main(arguments: O[Sequence[str]] = None) -> int:
    """Write the coverage table and return 1 when any source falls short."""
    parsed_arguments = parse_arguments(arguments)
    output_path      = resolve_output_path(parsed_arguments.output)

    sources        = source_files(parsed_arguments.source)
    interpreter    = parsed_arguments.python or coverage_interpreter()
    results, pairs = coverage_plan(sources)

    # Write every source row before starting the potentially long test run.
    write_table(output_path, results)
    print(f'Writing coverage table to {output_path}', file=sys.stderr)
    print(f'Running {len(pairs)} exact mirrored test files individually for {len(sources)} source files.', file=sys.stderr)

    with TemporaryDirectory(prefix='.test-coverage-', dir=PROJECT_ROOT) as temporary_directory:
        report_directory = Path(temporary_directory)

        for run_number, pair in enumerate(pairs, start=1):
            if parsed_arguments.progress:
                relative_source = pair.source_path.relative_to(PROJECT_ROOT)
                relative_test   = pair.test_path.relative_to(PROJECT_ROOT)
                print(f'[{run_number}/{len(pairs)}] {relative_test} -> {relative_source}',
                      file=sys.stderr)
            report_path = report_directory / f'{run_number}.json'

            results[pair.result_index] = run_pair(pair.source_path,
                                                  pair.test_path,
                                                  report_path,
                                                  interpreter,
                                                  include_branch=not parsed_arguments.no_branch)
            write_table(output_path, results)

    print(f'Completed {len(pairs)} isolated pytest runs.', file=sys.stderr)
    print(f'Coverage table written to {output_path}', file=sys.stderr)

    incomplete_results = [result for result in results if not result.fully_covered]
    if incomplete_results:
        print(render_table(incomplete_results), end='')
        return 1
    return 0


def test_generate_dedicated_coverage_report() -> None:
    """Run the utility when an IDE launches this file through pytest discovery."""
    _checks.assertEqual(main(()), 0)


if __name__ == '__main__':
    raise SystemExit(main())
