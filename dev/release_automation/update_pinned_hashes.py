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

---

This script updates TFC's `pinned_hashes.txt` file.

The pinned hashes file is a workaround for Git's SHA-1 based Merkle trees. It is
used until git 3.0 is released, and until GitHub supports SHA256-based commits.
"""

import argparse
import hashlib
import re

from pathlib import Path


SCRIPT_DIR        = Path(__file__).resolve().parent
PROJECT_ROOT      = SCRIPT_DIR.parent.parent
DEFAULT_HASH_LIST = PROJECT_ROOT / 'install' / 'pinned_hashes.txt'
DEFAULT_TARGETS   = (PROJECT_ROOT / 'install' / 'install.sh',
                     PROJECT_ROOT / 'dev'     / 'install_dev.sh')

MANIFEST_DIRS = ('install/launchers',
                 'install/os_specific',
                 'src')

MANIFEST_FILES = (
    'LICENSE-3RD-PARTY.md',
    'LICENSE.md',
    'assets/fonts/AtkinsonHyperlegibleMono-Regular.otf',
    'assets/icons/tfc_logo.png',
    'assets/tfc.png',
    'tfc-receiver.py',
    'tfc-relay.py',
    'tfc-transmitter.py',
    'install/requirements_files/requirements-relay.txt',
    'install/requirements_files/requirements.txt',
    'install/requirements_files/requirements-wiki.txt',
    'install/uninstall.sh',
    'reed_solomon/Cargo.lock',
    'reed_solomon/Cargo.toml',
    'reed_solomon/src/lib.rs',
)

MANIFEST_EXCLUDED_PATHS = {'install/launchers/tfc-dev.desktop'}

PINNED_HASHES_DIGEST_PATTERN = re.compile(
    r"^(?P<prefix>\s*PINNED_HASHES_DIGEST=')"
    r'(?P<digest>[0-9a-f]+)'
    r"(?P<suffix>'\s*)$"
)


def parse_args() -> argparse.Namespace:
    """Parse arguments."""
    parser = argparse.ArgumentParser(description='Replace the pinned hash-list digest inside installer scripts.')
    parser.add_argument('installers',
                        nargs = '*',
                        type  = Path,
                        help  = 'Installer scripts to update. Defaults to install/install.sh and dev/install_dev.sh.')
    parser.add_argument('--hash-list',
                        default = DEFAULT_HASH_LIST,
                        type    = Path,
                        help    = 'Path to the pinned hash list file.')
    return parser.parse_args()


def repo_relative_path(path_text: str) -> str:
    """Strip whitespace and a leading ./, then use forward slashes."""
    path_text = path_text.strip()
    if path_text.startswith('./'):
        path_text = path_text[2:]
    return Path(path_text).as_posix()


def calculate_blake2b_digest(file_path: Path) -> str:
    """Calculate the BLAKE2b digest."""
    digest = hashlib.blake2b()

    with file_path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(chunk)

    return digest.hexdigest()


def collect_whitelisted_paths(project_root   : Path,
                              manifest_dirs  : tuple[str, ...],
                              manifest_files : tuple[str, ...],
                              ) -> list[str]:
    """Collect the whitelisted paths."""
    expected_paths : list[str] = []
    seen           : set[str]  = set()

    for relative_path in manifest_files:
        repo_path = repo_relative_path(relative_path)
        absolute  = project_root / repo_path

        if not absolute.exists():
            raise FileNotFoundError(f'Whitelisted file does not exist: {repo_path}')
        if not absolute.is_file():
            raise RuntimeError(f'Whitelisted file is not a file: {repo_path}')

        if repo_path not in seen:
            expected_paths.append(repo_path)
            seen.add(repo_path)

    for relative_dir in manifest_dirs:
        repo_dir     = repo_relative_path(relative_dir)
        absolute_dir = project_root / repo_dir

        if not absolute_dir.exists():
            raise FileNotFoundError(f'Whitelisted directory does not exist: {repo_dir}')
        if not absolute_dir.is_dir():
            raise RuntimeError(f'Whitelisted directory is not a directory: {repo_dir}')

        for path in sorted(p for p in absolute_dir.rglob('*') if p.is_file()):
            repo_path = path.relative_to(project_root).as_posix()
            if repo_path == repo_relative_path(DEFAULT_HASH_LIST.relative_to(project_root).as_posix()):
                continue
            if repo_path in MANIFEST_EXCLUDED_PATHS:
                continue
            if '__pycache__' in path.parts:
                continue
            if path.suffix in {'.pyc', '.pyo'}:
                continue

            if repo_path not in seen:
                expected_paths.append(repo_path)
                seen.add(repo_path)

    return expected_paths


def build_hash_dict(project_root   : Path,
                    expected_paths : list[str]
                    ) -> dict[str, str]:
    """Build hash dictionary."""
    hash_dict: dict[str, str] = {}

    for relative_path in expected_paths:
        hash_dict[relative_path] = calculate_blake2b_digest(project_root / relative_path)

    return hash_dict


def write_hash_list(hash_list_path : Path,
                    hash_dict      : dict[str, str],
                    expected_paths : list[str]
                    ) -> None:
    """Write list of hashes."""
    hash_list_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f'{hash_dict[relative_path]} {relative_path}' for relative_path in expected_paths]
    hash_list_path.write_text('\n'.join(lines) + '\n')


def update_installer(installer_path       : Path,
                     pinned_hashes_digest : str
                     ) -> bool:
    """Update installer,"""
    lines = installer_path.read_text().splitlines()

    for index, line in enumerate(lines):
        match = PINNED_HASHES_DIGEST_PATTERN.match(line)
        if match is None:
            continue

        old_digest = match.group('digest')
        if old_digest == pinned_hashes_digest:
            return False

        lines[index] = f"{match.group('prefix')}{pinned_hashes_digest}{match.group('suffix')}"
        installer_path.write_text('\n'.join(lines) + '\n')
        return True

    raise RuntimeError(f'Could not locate PINNED_HASHES_DIGEST in {installer_path}.')


def main() -> None:
    """Replace pinned hashes in the installers."""
    args           = parse_args()
    hash_list_path = args.hash_list.resolve()
    installers     = tuple(path.resolve() for path in args.installers) or DEFAULT_TARGETS

    expected_paths = collect_whitelisted_paths(PROJECT_ROOT, MANIFEST_DIRS, MANIFEST_FILES)
    hash_dict      = build_hash_dict(PROJECT_ROOT, expected_paths)
    write_hash_list(hash_list_path, hash_dict, expected_paths)

    pinned_hashes_digest = calculate_blake2b_digest(hash_list_path)

    any_changes = False
    for installer_path in installers:
        changed = update_installer(installer_path, pinned_hashes_digest)
        any_changes = changed or any_changes

        try:
            display_path = installer_path.relative_to(PROJECT_ROOT)
        except ValueError:
            display_path = installer_path

        if changed:
            print(f'Updated {display_path}: {hash_list_path.relative_to(PROJECT_ROOT)}')

    if not any_changes:
        print('No installer hashes needed to be replaced.')


if __name__ == '__main__':
    main()
