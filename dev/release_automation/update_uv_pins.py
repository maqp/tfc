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

This script looks up the latest `uv` release on GitHub and updates the pinned
version and checksums in TFC's installation, development, and release scripts.
"""

import argparse
import json
import re

from dataclasses import dataclass
from pathlib import Path
from urllib.request import Request, urlopen


SCRIPT_DIR      = Path(__file__).resolve().parent
PROJECT_ROOT    = SCRIPT_DIR.parent.parent
DEFAULT_TARGETS = (PROJECT_ROOT / 'install' / 'install.sh',
                   PROJECT_ROOT / 'dev'     / 'install_dev.sh',
                   PROJECT_ROOT / 'dev'     / 'lan_server'         / 'install_lan_server_remotely.sh',
                   PROJECT_ROOT / 'dev'     / 'personal'           / 'dev_env_setup.sh',
                   PROJECT_ROOT / 'dev'     / 'release_automation' / 'run_pre_release_checks.sh')
LATEST_RELEASE_URL  = 'https://api.github.com/repos/astral-sh/uv/releases/latest'
SUPPORTED_ARCHIVES  = ('uv-aarch64-unknown-linux-gnu.tar.gz',
                       'uv-x86_64-unknown-linux-gnu.tar.gz')

UV_VERSION_PATTERN  = re.compile(
    r"^(?P<prefix>\s*UV_VERSION=')"
    r"(?P<version>[^']+)"
    r"(?P<suffix>'\s*)$"
)
SHA256_PATTERN      = re.compile(r'^[0-9a-f]{64}$')
UV_HASH_BLOCK_START = 'declare -A uv_archive_hashes=('

HTTP_HEADERS        = {'Accept': 'application/vnd.github+json',
                       'User-Agent': 'tfc-release-automation',
                       'X-GitHub-Api-Version': '2022-11-28'}

@dataclass(frozen=True)
class UvReleasePins:
    """Store a uv release tag and SHA256 digests for supported Linux archives."""

    version       : str
    archive_hashes: dict[str, str]


def parse_args() -> argparse.Namespace:
    """Parse optional installer paths and the release metadata URL."""
    parser = argparse.ArgumentParser(description='Update pinned uv versions and hashes in installer and development scripts.')
    parser.add_argument('installers',
                        nargs = '*',
                        type  = Path,
                        help  = 'Scripts to update. Defaults to both application installers and the dev scripts that bootstrap uv.',)
    parser.add_argument('--release-url',
                        default = LATEST_RELEASE_URL,
                        help    = 'URL that returns the latest uv release metadata as JSON.')
    return parser.parse_args()


def fetch_json(url: str) -> dict[str, object]:
    """Fetch JSON using the GitHub API headers and a 30-second timeout."""
    request = Request(url, headers=HTTP_HEADERS)

    with urlopen(request, timeout=30) as response:
        return json.load(response)


def fetch_text(url: str) -> str:
    """Fetch UTF-8 text using the GitHub API headers and a 30-second timeout."""
    request = Request(url, headers=HTTP_HEADERS)

    with urlopen(request, timeout=30) as response:
        return response.read().decode('utf-8')


def parse_checksum_digest(checksum_text: str, archive_name: str) -> str:
    """Validate a SHA256 checksum and its optional archive name, returning lowercase hex."""
    parts = checksum_text.strip().split()
    if not parts:
        raise RuntimeError(f'Checksum file for {archive_name} was empty.')

    digest = parts[0].lower()
    if SHA256_PATTERN.fullmatch(digest) is None:
        raise RuntimeError(f'Checksum file for {archive_name} did not contain a SHA256 digest.')

    if len(parts) >= 2:
        listed_name = parts[-1].lstrip('*')
        if listed_name != archive_name:
            raise RuntimeError(
                f'Checksum file for {archive_name} listed {listed_name} instead.'
            )

    return digest


def extract_metadata_digest(asset: dict[str, object], archive_name: str) -> str | None:
    """Validate an asset's SHA256 metadata digest, or return None when absent."""
    digest = asset.get('digest')
    if not isinstance(digest, str):
        return None

    algorithm, separator, hex_digest = digest.partition(':')
    if separator == '' or algorithm.lower() != 'sha256':
        raise RuntimeError(f'{archive_name} used unsupported digest metadata: {digest}')

    hex_digest = hex_digest.lower()
    if SHA256_PATTERN.fullmatch(hex_digest) is None:
        raise RuntimeError(f'{archive_name} metadata digest was malformed: {digest}')

    return hex_digest


def extract_release_pins(release_data: dict[str, object]) -> UvReleasePins:
    """Resolve supported archive hashes, rejecting missing digests or conflicting sources."""
    version = release_data.get('tag_name')
    if not isinstance(version, str) or version == '':
        raise RuntimeError('uv latest release metadata did not provide a tag_name.')

    assets = release_data.get('assets')
    if not isinstance(assets, list):
        raise RuntimeError('uv latest release metadata did not provide an asset list.')

    assets_by_name: dict[str, dict[str, object]] = {}
    for asset in assets:
        if not isinstance(asset, dict):
            continue

        name = asset.get('name')
        if isinstance(name, str):
            assets_by_name[name] = asset

    archive_hashes: dict[str, str] = {}
    for archive_name in SUPPORTED_ARCHIVES:
        archive_asset = assets_by_name.get(archive_name)
        if archive_asset is None:
            raise RuntimeError(f'uv latest release is missing {archive_name}.')

        metadata_digest = extract_metadata_digest(archive_asset, archive_name)

        checksum_asset  = assets_by_name.get(f'{archive_name}.sha256')
        checksum_digest = None
        if checksum_asset is not None:
            checksum_url = checksum_asset.get('browser_download_url')
            if not isinstance(checksum_url, str) or checksum_url == '':
                raise RuntimeError(f'Checksum asset for {archive_name} did not include a download URL.')

            checksum_digest = parse_checksum_digest(fetch_text(checksum_url), archive_name)

        if checksum_digest is None and metadata_digest is None:
            raise RuntimeError(f'No SHA256 digest was available for {archive_name}.')
        if checksum_digest is not None and metadata_digest is not None and checksum_digest != metadata_digest:
            raise RuntimeError(f'Checksum mismatch for {archive_name} between release metadata and checksum file.')

        archive_hashes[archive_name] = checksum_digest or metadata_digest or ''

    return UvReleasePins(version, archive_hashes)


def resolve_latest_pins(release_url: str) -> UvReleasePins:
    """Fetch release metadata and resolve its version and validated archive hashes."""
    return extract_release_pins(fetch_json(release_url))


def render_uv_hash_block(archive_hashes: dict[str, str]) -> list[str]:
    """Render the Bash associative array with archive names in sorted order."""
    lines = [UV_HASH_BLOCK_START]

    for archive_name in sorted(archive_hashes):
        lines.append(f"    ['{archive_name}']='{archive_hashes[archive_name]}'")

    lines.append(')')
    return lines


def update_installer(installer_path: Path, pins: UvReleasePins) -> bool:
    """Update an installer's uv version and hash block, returning whether it changed."""
    lines = installer_path.read_text(encoding='utf-8').splitlines()

    version_updated = False
    for index, line in enumerate(lines):
        match = UV_VERSION_PATTERN.match(line)
        if match is None:
            continue

        old_version = match.group('version')
        if old_version != pins.version:
            lines[index]    = f"{match.group('prefix')}{pins.version}{match.group('suffix')}"
            version_updated = True
        break
    else:
        raise RuntimeError(f'Could not locate UV_VERSION in {installer_path}.')

    block_start = None
    for index, line in enumerate(lines):
        if line == UV_HASH_BLOCK_START:
            block_start = index
            break

    if block_start is None:
        raise RuntimeError(f'Could not locate uv_archive_hashes block in {installer_path}.')

    block_end = block_start + 1
    while block_end < len(lines) and lines[block_end] != ')':
        block_end += 1

    if block_end >= len(lines):
        raise RuntimeError(f'Could not find the end of uv_archive_hashes block in {installer_path}.')

    new_block     = render_uv_hash_block(pins.archive_hashes)
    block_updated = lines[block_start:block_end + 1] != new_block

    if version_updated or block_updated:
        lines[block_start:block_end + 1] = new_block
        installer_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        return True

    return False


def main() -> None:
    """Update the selected installers from release metadata and report any changes."""
    args       = parse_args()
    installers = tuple(path.resolve() for path in args.installers) or DEFAULT_TARGETS
    pins       = resolve_latest_pins(args.release_url)

    any_changes = False
    for installer_path in installers:
        changed     = update_installer(installer_path, pins)
        any_changes = changed or any_changes

        try:
            display_path = installer_path.relative_to(PROJECT_ROOT)
        except ValueError:
            display_path = installer_path

        if changed:
            print(f'Updated {display_path}: uv {pins.version}')

    if not any_changes:
        print(f'No uv pin updates required. Latest release remains {pins.version}.')


if __name__ == '__main__':
    main()
