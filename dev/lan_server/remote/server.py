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

This TFC's minimal Dulwich-based LAN Git server that allows working
on the installer without pushing incomplete TFC versions to GitHub.
"""

import hashlib
import os

from collections.abc import Iterable
from contextlib import ExitStack
from pathlib import Path
from typing import Optional
from wsgiref.types import StartResponse, WSGIEnvironment

from dulwich.errors import NotGitRepository
from dulwich.repo import Repo
from dulwich.server import Backend
from dulwich.web import make_wsgi_chain
from flask import Flask, Response, send_from_directory
from werkzeug.serving import run_simple


SERVER_HOME = Path(os.environ.get("GIT_MOCK_SERVER_HOME", Path.home() / "tfc_dev_server" / "git_server")).expanduser()
REPO_ROOT   = Path(os.environ.get("GIT_MOCK_SERVER_REPO_ROOT", SERVER_HOME / "repos")).expanduser()

AUTORUN_PATH = Path(os.environ.get('GIT_MOCK_SERVER_AUTORUN_PATH',
                                   SERVER_HOME.parent / 'tfc_rsynced/dev/platform_tester/test_platform.py')).expanduser()

SERVER_HOST = os.environ.get("GIT_MOCK_SERVER_HOST", "0.0.0.0")
SERVER_PORT = int(os.environ.get("GIT_MOCK_SERVER_PORT", "5002"))

DISPLAY_OWNER      = os.environ.get("GIT_MOCK_SERVER_OWNER", "maqp")
DISPLAY_REPOSITORY = os.environ.get("GIT_MOCK_SERVER_REPOSITORY", "tfc.git")
DISPLAY_WIKI       = f'{DISPLAY_REPOSITORY.removesuffix(".git")}.wiki.git'


def _resolve_install_script() -> Path:
    """Return the first configured or conventional development installer."""
    configured = os.environ.get("GIT_MOCK_SERVER_INSTALL_SH")
    candidates = []

    if configured:
        candidates.append(Path(configured).expanduser())

    candidates.extend([SERVER_HOME / "install.sh",
                       Path(__file__).resolve().with_name("install.sh"),
                       Path(__file__).resolve().with_name("install_dev.sh"),
                       Path(__file__).resolve().parent.parent / "install_dev.sh"])

    for candidate in candidates:
        if candidate.is_file():
            return candidate

    return candidates[0]


INSTALL_SH_PATH = _resolve_install_script()


def _repo_from_path(path_info: str) -> Optional[Path]:
    """Resolve `/owner/repo.git/...` URLs into a repository below `REPO_ROOT`."""
    parts = [p for p in path_info.split("/") if p]
    if not parts:
        return None

    repo_idx = next((i for i, p in enumerate(parts) if p.endswith(".git")), None)
    if repo_idx is None:
        return None

    owner_parts = parts[:repo_idx]
    repo_name   = parts[repo_idx]

    rel_repo_path  = Path(*owner_parts, repo_name) if owner_parts else Path(repo_name)
    repo_fs_path   = (REPO_ROOT / rel_repo_path).resolve()
    repo_root_norm = REPO_ROOT.resolve()

    if repo_fs_path != repo_root_norm and repo_root_norm not in repo_fs_path.parents:
        return None

    return repo_fs_path


class RepoBackend(Backend):
    """Open repositories for one Git request."""

    def __init__(self, repositories: ExitStack) -> None:
        """Register opened repositories with the request's exit stack."""
        self.repositories = repositories

    def open_repository(self, path: str | bytes | bytearray | memoryview) -> Repo:
        """Open the repository at the requested URL or let Dulwich return 404."""
        if isinstance(path, (bytes, bytearray, memoryview)):
            path = bytes(path).decode(errors='surrogateescape')

        repo_path = _repo_from_path(path)
        if repo_path is None or not repo_path.is_dir():
            raise NotGitRepository('Repository not found')

        try:
            return self.repositories.enter_context(Repo(str(repo_path)))
        except (NotGitRepository, OSError) as error:
            raise NotGitRepository('Repository not found') from error


flask_app = Flask(__name__)


@flask_app.get("/health")
def health() -> Response:
    """Check if server is available."""
    return Response("ok\n", mimetype="text/plain")


@flask_app.get("/install")
def install() -> Response:
    """Get the installer."""
    return _installer_response(INSTALL_SH_PATH, 'application/x-sh')


@flask_app.get('/autorun')
@flask_app.get('/apt.py', defaults={'download_name': 'apt.py'})
def autorun(download_name : str | None = None) -> Response:
    """Download the tester with this server's public-key hash already pinned."""
    response = _installer_response(AUTORUN_PATH, 'text/x-python')
    if response.status_code != 200:
        return response
    public_key = _installer_response(INSTALL_SH_PATH.with_name('pubkey.gpg'), 'application/pgp-keys')
    if public_key.status_code != 200:
        return public_key

    source = response.get_data()
    marker = b'__TFC_SERVER_KEY_HASH__'
    if source.count(marker) != 1:
        return Response('Invalid platform tester key-hash placeholder\n', status=500, mimetype='text/plain')
    key_hash = hashlib.blake2b(public_key.get_data()).hexdigest().encode()
    response.set_data(source.replace(marker, key_hash))
    if download_name is not None:
        response.headers.set('Content-Disposition', 'attachment', filename=download_name)
    return response


def _installer_response(path: Path, mime_type: str) -> Response:
    """Serve one explicitly selected installer artifact."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return Response(f"{path.name} not found\n", status=404, mimetype="text/plain")
    except PermissionError:
        return Response(f"{path.name} not readable\n", status=403, mimetype="text/plain")
    except OSError:
        return Response(f'failed to read {path.name}\n', status=500, mimetype='text/plain')

    return Response(
        data,
        mimetype=mime_type,
        headers={
            "Content-Disposition": f'attachment; filename="{path.name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@flask_app.get('/<owner>/<repository>/install/<filename>')
def installer_download(owner: str, repository: str, filename: str) -> Response:
    """Expose the local test installer, its signature, and its public key."""
    if owner != DISPLAY_OWNER or repository != DISPLAY_REPOSITORY:
        return Response('Repository not found\n', status=404, mimetype='text/plain')
    artifacts = {
        'install.sh': (INSTALL_SH_PATH, 'application/x-sh'),
        'install.sh.asc': (INSTALL_SH_PATH.with_name('install.sh.asc'), 'application/pgp-signature'),
        'pubkey.gpg': (INSTALL_SH_PATH.with_name('pubkey.gpg'), 'application/pgp-keys'),
    }
    artifact = artifacts.get(filename)
    if artifact is None:
        return Response('Artifact not found\n', status=404, mimetype='text/plain')
    return _installer_response(*artifact)


@flask_app.get('/<owner>/<repository>/wiki-bundle.tar')
def wiki_download(owner: str, repository: str) -> Response:
    """Stream the published wiki bundle without loading the archive into memory."""
    if owner != DISPLAY_OWNER or repository != DISPLAY_WIKI:
        return Response('Repository not found\n', status=404, mimetype='text/plain')
    return send_from_directory(SERVER_HOME, 'wiki-bundle.tar', as_attachment=True)


# LAN server for testing does not need HTTPS
# noinspection HttpUrlsUsage
@flask_app.get("/")
def index() -> Response:
    """Serve the home page."""
    return Response(
        (
            "TFCDevGitServer is running.\n"
            f"Repository root: {REPO_ROOT}\n"
            f"Clone URL: http://HOST:{SERVER_PORT}/{DISPLAY_OWNER}/{DISPLAY_REPOSITORY}\n"
            f"Wiki clone URL: http://HOST:{SERVER_PORT}/{DISPLAY_OWNER}/{DISPLAY_WIKI}\n"
            f"Wiki bundle: http://HOST:{SERVER_PORT}/{DISPLAY_OWNER}/{DISPLAY_WIKI}/wiki-bundle.tar\n"
            f"Install script: http://HOST:{SERVER_PORT}/install\n"
            f"Platform tester: wget http://HOST:{SERVER_PORT}/apt.py && python3 apt.py\n"
            f"Signed installer downloads: http://HOST:{SERVER_PORT}/{DISPLAY_OWNER}/{DISPLAY_REPOSITORY}/install/\n"
        ),
        mimetype="text/plain",
    )


def git_response(environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
    """Keep repositories open until Git finishes writing the response."""
    with ExitStack() as repositories:
        git_app = make_wsgi_chain(RepoBackend(repositories))
        yield from git_app(environ, start_response)


def application(environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
    """Route Flask endpoints to Flask and everything else to Dulwich smart-HTTP."""
    path = environ.get("PATH_INFO", "") or ""

    if (path in ('/', '/apt.py', '/autorun') or path.startswith("/health") or path.startswith("/install")
            or path.startswith(f'/{DISPLAY_OWNER}/{DISPLAY_REPOSITORY}/install/')
            or path == f'/{DISPLAY_OWNER}/{DISPLAY_WIKI}/wiki-bundle.tar'):
        return flask_app.wsgi_app(environ, start_response)

    return git_response(environ, start_response)


if __name__ == "__main__":
    run_simple(SERVER_HOST, SERVER_PORT, application, threaded=True)
