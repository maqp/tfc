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

test_platform.py is a utility that is separately downloaded from the Dulwich-based LAN Git server.
It automates installation of each TFC configuration (TCB, Relay, Local Testing and Dev configuration)
during a single session, and optionally runs unit tests and/or end-to-end tests on that OS.

Run the platform tester on the distro you want to test.

wget http://192.168.1.8:5002/apt.py && python3 apt.py

Note: Tails configuration is not compatible as connections to LAN IPs is blocked. Tails is only tested by downloading
      a real release from GitHub, right-clicking the TFC-Relay launcher, and selecting the Launch-Test option which
      sets up Default profile with random ephemeral private key.
"""

import grp
import hashlib
import json
import os
import platform
import pwd
import selectors
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.request import urlopen

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Shell commands                               │
# └───────────────────────────────────────────────────────────────────────────┘

def run_in_shell(command     : Sequence[str],
                 log         : Path,
                 *,
                 cwd         : Path | None              = None,
                 timeout     : float                    = 1800,
                 interactive : bool                     = False,
                 keep_sudo   : bool                     = False,
                 display     : bool                     = True,
                 env         : Mapping[str, str] | None = None,
                 ) -> str:
    """Run an argument vector, tee output to a log, and enforce a time limit.

    Refresh cached sudo credentials during long installations and test suites.
    Cancellation stops the process tree before rollback begins.
    Despite the name, commands never pass through shell interpolation.
    """
    environment = dict(os.environ)
    if env is not None:
        environment.update(env)

    if command[0] == 'sudo':
        command   = ['sudo', '-n', *command[1:]]
        keep_sudo = True

    heading = f'\n$ {shlex.join(command)}\n'
    if display:
        print(heading, flush=True)

    output = bytearray()

    deadline     = time.monotonic() + timeout
    sudo_refresh = time.monotonic() + 60

    with log.open('ab') as transcript:
        transcript.write(heading.encode())
        transcript.flush()
        with subprocess.Popen(command,
                              cwd    = cwd,
                              env    = environment,
                              stdin  = None if interactive else subprocess.DEVNULL,
                              stdout = subprocess.PIPE,
                              stderr = subprocess.STDOUT) as process:
            assert process.stdout is not None
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while selector.get_map():
                        if keep_sudo and time.monotonic() >= sudo_refresh:
                            subprocess.run(['sudo', '-n', '-v'], stdin=subprocess.DEVNULL, check=True)
                            sudo_refresh = time.monotonic() + 60
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise subprocess.TimeoutExpired(command, timeout)
                        for key, _events in selector.select(min(remaining, 0.2)):
                            chunk = os.read(key.fd, 65536)
                            if not chunk:
                                selector.unregister(key.fd)
                                continue
                            output.extend(chunk)
                            if len(output) > 8 * 1024 * 1024:
                                del output[:-8 * 1024 * 1024]
                            transcript.write(chunk)
                            transcript.flush()
                            if display:
                                sys.stdout.buffer.write(chunk)
                                sys.stdout.buffer.flush()

                return_code = process.wait(timeout=max(0.01, deadline - time.monotonic()))
                if return_code:
                    raise subprocess.CalledProcessError(return_code, command, output=output.decode(errors='replace'))
            except BaseException:
                # sudo children may have a different uid from the tester.
                if process.poll() is None:
                    stop_process_tree(process.pid)
                process.wait()
                raise
            finally:
                process.stdout.close()

    return output.decode(errors='replace')


def stop_process_tree(pid: int) -> None:
    """Kill descendants before their parent, retaining the installer's terminal."""
    listing = subprocess.run(['ps', '-eo', 'pid=,ppid='], capture_output=True, text=True, check=True)

    descendants = [pid]
    parents     = [tuple(map(int, line.split())) for line in listing.stdout.splitlines()]
    for parent in descendants:
        for child, owner in parents:
            if owner == parent:
                descendants.append(child)
    for child in reversed(descendants):
        try:
            os.kill(child, 9)
        except ProcessLookupError:
            continue
        except PermissionError:
            subprocess.run(['sudo', '-n', 'kill', '-KILL', '--', str(child)], check=True)

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                    Installation snapshots and cleanup                     │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(frozen=True, slots=True)
class InstallationSnapshot:
    """Retain the concrete machine state needed after one installer run."""

    packages    : dict[str, str]
    paths       : list[str]
    existing    : list[str]
    new_parents : list[str]
    serial      : dict[str, tuple[int, int, int]]
    groups      : list[str]
    networks_up : list[str]


def installed_packages(manager: str, log: Path) -> dict[str, str]:
    """Read installed package identities and versions without querying a server."""
    if manager == 'apt':
        command = ['dpkg-query', '-W', '-f=${binary:Package}\t${Version}\t${db:Status-Status}\n']
    elif manager == 'pacman':
        command = ['pacman', '-Q']
    else:
        command = ['rpm', '-qa', '--qf', '%{NAME}.%{ARCH}\t%{VERSION}-%{RELEASE}\n']

    output = run_in_shell(command, log, display=False)
    packages: dict[str, str] = {}
    for line in output.splitlines():
        fields = line.split()
        if manager == 'apt':
            if len(fields) != 3 or fields[2] != 'installed':
                continue
        elif len(fields) != 2:
            raise RuntimeError(f'Unexpected package inventory line: {line!r}')
        packages[fields[0]] = fields[1]
    if not packages:
        raise RuntimeError('The package inventory is empty; refusing to run without a baseline.')
    return packages


def managed_paths() -> list[Path]:
    """List installer destinations and download caches that tests must restore."""
    home = Path.home()

    paths = [Path('/opt/tfc'), home / 'tfc', home / '.tfc',
             Path('/opt/install.sh'), Path('/opt/install.sh.asc'), Path('/opt/pubkey.asc'), Path('/opt/pubkey.gpg'),
             Path('/usr/share/pixmaps/tfc.png'), Path('/etc/onion-grater.d/tfc.yml'),
             Path('/etc/qubes-rpc/tfc.NetworkerDestination'), Path('/etc/qubes-rpc/tfc.SourceNetworker')]

    for name in ('tfc-dev', 'tfc-local-test', 'tfc-transmitter', 'tfc-receiver', 'tfc-relay',
                 'tfc-transmitter-qubes', 'tfc-receiver-qubes', 'tfc-relay-qubes', 'tfc-relay-tails'):
        paths.append(Path('/usr/share/applications') / f'{name}.desktop')
    for name in ('tfc-transmitter', 'tfc-receiver', 'tfc-relay'):
        paths.append(Path('/usr/bin') / name)
    for owner in (home, Path('/root')):
        paths.extend([owner / '.cargo/registry', owner / '.cargo/git',
                      owner / '.cargo/.global-cache', owner / '.cargo/.package-cache',
                      owner / '.cargo/.package-cache-mutate',
                      owner / '.cache/uv', owner / '.cache/pip'])
    return paths


def take_snapshot(manager: str, directory: Path) -> InstallationSnapshot:
    """Record rollback information before moving any original files aside."""
    log = directory / 'commands.log'

    paths = managed_paths()

    # sudo test also handles root caches which the desktop user cannot inspect.
    existing = []
    for path in paths:
        output = run_in_shell(['sudo', 'sh', '-c', 'if [ -e "$1" ] || [ -L "$1" ]; then echo yes; fi',
                               'sh', str(path)], log, display=False)
        if output.strip() == 'yes':
            existing.append(str(path))

    serial = {}
    for path in [*Path('/dev').glob('ttyUSB*'), Path('/dev/ttyS0')]:
        if path.exists():
            metadata = path.stat()
            serial[str(path)] = (metadata.st_uid, metadata.st_gid, stat.S_IMODE(metadata.st_mode))

    user   = pwd.getpwuid(os.getuid()).pw_name
    groups = [group.gr_name for group in grp.getgrall() if user in group.gr_mem]

    networks_up = []
    for interface in Path('/sys/class/net').iterdir():
        if (interface / 'device').exists() and int((interface / 'flags').read_text().strip(), 16) & 1:
            networks_up.append(interface.name)

    parents: set[Path] = set()
    for path in paths:
        parents.update(path.parents)
    parents.discard(Path('/'))

    new_parents = []
    for parent in sorted(parents):
        # The shell keeps an absent directory from becoming a failed command.
        output = run_in_shell(['sudo', 'sh', '-c', 'if [ -d "$1" ]; then echo yes; fi', 'sh', str(parent)],
                              log, display=False)
        if output.strip() != 'yes':
            new_parents.append(str(parent))

    snapshot = InstallationSnapshot(installed_packages(manager, log), [str(path) for path in paths],
                                    existing, new_parents, serial, groups, networks_up)
    manifest = directory / 'snapshot.json'
    manifest.write_text(json.dumps(asdict(snapshot), indent=2) + '\n')
    return snapshot


def set_aside_files(snapshot: InstallationSnapshot, directory: Path) -> None:
    """Move original destinations into numbered backups recorded in the manifest."""
    log = directory / 'commands.log'
    for index, path in enumerate(snapshot.paths):
        if path in snapshot.existing:
            run_in_shell(['sudo', 'mv', '--', path, str(directory / f'backup-{index}')], log)


def restore_files(snapshot: InstallationSnapshot, directory: Path) -> None:
    """Remove test destinations and return originals, including broken symlinks."""
    log = directory / 'commands.log'
    for index, path in enumerate(snapshot.paths):
        backup = directory / f'backup-{index}'
        output = run_in_shell(['sudo', 'sh', '-c', 'if [ -e "$1" ] || [ -L "$1" ]; then echo yes; fi',
                               'sh', str(backup)], log, display=False)
        if path in snapshot.existing and output.strip() != 'yes':
            # The backup move failed, or this original was already restored.
            continue
        run_in_shell(['sudo', 'rm', '-rf', '--', path], log)
        if path in snapshot.existing:
            run_in_shell(['sudo', 'mv', '--', str(backup), path], log)

    # Verify every destination's presence against the pre-install snapshot.
    for path in snapshot.paths:
        output = run_in_shell(['sudo', 'sh', '-c', 'if [ -e "$1" ] || [ -L "$1" ]; then echo yes; fi',
                               'sh', path], log, display=False)
        if (output.strip() == 'yes') != (path in snapshot.existing):
            raise RuntimeError(f'File cleanup verification failed: {path}')

    for parent in sorted(snapshot.new_parents, key=lambda name: len(Path(name).parts), reverse=True):
        run_in_shell(['sudo', 'sh', '-c', 'if [ -d "$1" ]; then rmdir --ignore-fail-on-non-empty -- "$1"; fi',
                      'sh', parent], log, display=False)


def restore_permissions(snapshot: InstallationSnapshot, log: Path) -> None:
    """Restore serial group membership and permissions changed by the installer."""
    user = pwd.getpwuid(os.getuid()).pw_name
    for group in ('dialout', 'uucp'):
        try:
            members = grp.getgrnam(group).gr_mem
        except KeyError:
            continue
        if user in members and group not in snapshot.groups:
            run_in_shell(['sudo', 'gpasswd', '-d', user, group], log)

    for name, (uid, gid, mode) in snapshot.serial.items():
        path = Path(name)
        if not path.exists():
            raise RuntimeError(f'Cannot restore unplugged serial device: {path}')
        run_in_shell(['sudo', 'chown', f'{uid}:{gid}', name], log)
        run_in_shell(['sudo', 'chmod', f'{mode:o}', name], log)
        metadata = path.stat()
        if (metadata.st_uid, metadata.st_gid, stat.S_IMODE(metadata.st_mode)) != (uid, gid, mode):
            raise RuntimeError(f'Serial permission cleanup verification failed: {path}')

    for group in ('dialout', 'uucp'):
        try:
            added = user in grp.getgrnam(group).gr_mem and group not in snapshot.groups
        except KeyError:
            continue
        if added:
            raise RuntimeError(f'Serial group cleanup verification failed: {group}')


def restore_network(snapshot: InstallationSnapshot, log: Path) -> None:
    """Bring hardware interfaces disabled by the TCB installer back up."""
    for name in snapshot.networks_up:
        flags = Path('/sys/class/net') / name / 'flags'
        if not flags.exists():
            raise RuntimeError(f'Cannot restore missing network interface: {name}')
        if not int(flags.read_text().strip(), 16) & 1:
            run_in_shell(['sudo', 'ip', 'link', 'set', name, 'up'], log)
        if not int(flags.read_text().strip(), 16) & 1:
            raise RuntimeError(f'Network cleanup verification failed: {name}')


def remove_new_packages(snapshot : InstallationSnapshot,
                        manager  : str,
                        log      : Path,
                        ) -> None:
    """Remove exactly the package additions, including transitive dependencies."""
    current = installed_packages(manager, log)
    added   = sorted(current.keys() - snapshot.packages.keys())
    if added:
        if manager == 'apt':
            # APT may otherwise remove pre-existing reverse dependencies too.
            native_arch = run_in_shell(['dpkg', '--print-architecture'], log, display=False).strip()
            preview     = run_in_shell(['sudo', 'apt-get', '--simulate', 'purge', '--no-auto-remove', '--', *added], log,
                                      env={'LC_ALL': 'C'}, display=False)
            for line in preview.splitlines():
                fields = line.split()
                if fields and fields[0] in ('Remv', 'Purg'):
                    name     = fields[1]
                    identity = name
                    if identity not in current:
                        package, separator, architecture = name.partition(':')
                        # APT omits the native suffix that dpkg uses for Multi-Arch packages.
                        if not separator and f'{name}:{native_arch}' in current:
                            identity = f'{name}:{native_arch}'
                        elif architecture == native_arch and package in current:
                            identity = package
                    if identity not in added:
                        raise RuntimeError(f'Refusing to remove pre-existing package: {name}')
            command = ['sudo', 'apt-get', 'purge', '-y', '--no-auto-remove', '--', *added]
        elif manager == 'pacman':
            command = ['sudo', 'pacman', '-R', '--noconfirm', '--', *added]
        else:
            protected = sorted({name.rsplit('.', 1)[0] for name in snapshot.packages})

            command = ['sudo', 'dnf', '-y', '--setopt=clean_requirements_on_remove=False',
                       '--setopt=protected_packages=' + ','.join(protected), 'remove', *added]
        run_in_shell(command, log)

    remaining = installed_packages(manager, log)
    if remaining.keys() != snapshot.packages.keys():
        missing = sorted(snapshot.packages.keys() - remaining.keys())
        extra   = sorted(remaining.keys() - snapshot.packages.keys())
        raise RuntimeError(f'Package cleanup verification failed. Missing: {missing}; remaining additions: {extra}')

    upgraded = [name for name, version in remaining.items() if version != snapshot.packages[name]]
    if upgraded:
        print('Pre-existing packages changed version (retained): ' + ', '.join(sorted(upgraded)))


def clean_installation(snapshot  : InstallationSnapshot,
                       manager   : str,
                       directory : Path,
                       ) -> None:
    """Attempt every cleanup phase even if another phase fails; retain backups."""
    log = directory / 'commands.log'
    failures = []
    actions: tuple[Callable[[], None], ...] = (lambda: restore_network(snapshot, log),
                                              lambda: restore_permissions(snapshot, log),
                                              lambda: remove_new_packages(snapshot, manager, log),
                                              lambda: restore_files(snapshot, directory))
    for action in actions:
        try:
            action()
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            failures.append(str(error))
    if failures:
        raise RuntimeError('Cleanup incomplete; keep snapshot and backups in '
                           f'{directory}: ' + '; '.join(failures))

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                        Platform installation tests                        │
# └───────────────────────────────────────────────────────────────────────────┘

def detect_platform() -> tuple[str, str]:
    """Detect the package manager for the five standard install configurations."""
    if platform.system() != 'Linux':
        raise RuntimeError('Platform testing requires Linux.')
    release   = platform.freedesktop_os_release()
    distro_id = release['ID']
    distro    = release.get('PRETTY_NAME', distro_id)
    family    = {distro_id, *release.get('ID_LIKE', '').split()}
    if distro_id == 'tails' or Path('/etc/qubes-rpc').is_dir():
        raise RuntimeError('These five install configurations require a standard Debian/Ubuntu, PureOS, '
                           'Arch, Fedora, or CentOS system.')
    if distro_id == 'pureos' or family & {'debian', 'ubuntu', 'tails'}:
        manager = 'apt'
    elif family & {'arch', 'manjaro'}:
        manager = 'pacman'
    elif family & {'fedora', 'rhel', 'centos'}:
        manager = 'dnf'
    else:
        raise RuntimeError(f'Unsupported distribution: {distro}')

    return distro, manager


def download_installer(repository : str,
                       key_hash   : str,
                       directory  : Path,
                       ) -> Path:
    """Fetch and authenticate the helper server's published development installer."""
    if len(key_hash) != 128 or any(character not in '0123456789abcdef' for character in key_hash):
        raise ValueError('Download the configured tester from the helper server /apt.py endpoint.')

    public_key = directory / 'pubkey.gpg'
    signature  = directory / 'install.sh.asc'
    installer  = directory / 'install.sh'
    log        = directory / 'download.log'

    if shutil.which('gpgv') is not None:
        verify = ['gpgv', '--keyring', str(public_key), str(signature), str(installer)]
    elif shutil.which('sqv') is not None:
        verify = ['sqv', '--keyring', str(public_key), '--signature-file', str(signature), str(installer)]
    else:
        raise RuntimeError('Installer signature verification requires gpgv or sqv.')

    for name in ('install.sh', 'install.sh.asc', 'pubkey.gpg'):
        url = repository.rstrip('/') + '/install/' + name
        print(f'Downloading {url}', flush=True)
        with urlopen(url, timeout=30) as response:
            data = response.read(5 * 1024 * 1024 + 1)
        if not data or len(data) > 5 * 1024 * 1024:
            raise ValueError(f'Empty or oversized installer artifact: {name}')
        (directory / name).write_bytes(data)

    if hashlib.blake2b(public_key.read_bytes()).hexdigest() != key_hash:
        raise ValueError('The helper server public key does not match the configured BLAKE2b hash.')
    run_in_shell(verify, log)

    # The server intentionally publishes install_dev.sh under the install.sh name.
    source = installer.read_text()
    repository_lines = [line for line in source.splitlines() if line.startswith('URL_REPOSITORY=')]
    if len(repository_lines) != 1:
        raise ValueError('The server did not publish the expected development installer.')
    values = shlex.split(repository_lines[0].partition('=')[2])
    if values != [repository.rstrip('/')]:
        raise ValueError('The development installer clone URL differs from the selected helper repository.')
    run_in_shell(['bash', '-n', str(installer)], log)
    return installer


def check_installation(configuration: str, log: Path) -> Path:
    """Check installed artifacts and boot the real GUI with its installed Python."""
    root   = Path.home() / 'tfc' if configuration == 'dev' else Path('/opt/tfc')
    python = root / 'venv/bin/python3'
    if not python.is_file():
        raise RuntimeError(f'Installer did not create {python}')

    desktops = {
        'tcb-source'      : 'tfc-transmitter',
        'tcb-destination' : 'tfc-receiver',
        'relay'           : 'tfc-relay',
        'local'           : 'tfc-local-test',
        'dev'             : 'tfc-dev',
    }
    desktop = Path('/usr/share/applications') / f'{desktops[configuration]}.desktop'
    for artifact in (desktop, Path('/usr/share/pixmaps/tfc.png'), root / 'reed_solomon/libreed_solomon.so'):
        if not artifact.is_file() or artifact.stat().st_size == 0:
            raise RuntimeError(f'Missing or empty installation artifact: {artifact}')

    scripts = {
        'tcb-source':      ('tfc-transmitter.py',),
        'tcb-destination': ('tfc-receiver.py',),
        'relay':           ('tfc-relay.py',),
        'local':           ('tfc-local-test.py',),
        'dev':             ('tfc-local-test.py',),
    }
    if configuration in ('tcb-source', 'tcb-destination'):
        unused = 'tfc-receiver' if configuration == 'tcb-source' else 'tfc-transmitter'
        if (desktop.parent / f'{unused}.desktop').exists():
            raise RuntimeError(f'Installer kept the unused {unused} desktop entry.')
    for script in scripts[configuration]:
        command = [str(python), str(root / script), '--launch-test']
        run_in_shell(command, log, cwd=root, timeout=60,
                     env={'TFC_WORKING_DIR': str(log.parent / 'launch-data')})
    return root


def run_configuration_test(installer      : Path,
                           manager        : str,
                           configuration  : str,
                           directory      : Path,
                           *,
                           run_unit_tests : bool,
                           run_e2e_tests  : bool,
                           ) -> bool:
    """Install one configuration and always verify cleanup before returning."""
    print(f'\nTesting {configuration}\nSnapshot and logs: {directory}', flush=True)

    log = directory / 'commands.log'

    snapshot = take_snapshot(manager, directory)
    failure: str | None = None
    try:
        set_aside_files(snapshot, directory)
        if configuration == 'tcb-source':
            options = ['tcb', '--transmitter']
        elif configuration == 'tcb-destination':
            options = ['tcb', '--receiver']
        else:
            options = [configuration, '--unattended']
        run_in_shell(['bash', str(installer), *options], log, cwd=directory, timeout=7200, keep_sudo=True)

        root = check_installation(configuration, log)
        if configuration == 'dev':
            python = str(root / 'venv/bin/python3')
            suite_failures = []
            if run_unit_tests:
                try:
                    run_in_shell([python, '-m', 'pytest', 'tests/unittests'], log,
                                 cwd=root, timeout=14400, keep_sudo=True,
                                 env={'QT_QPA_PLATFORM': 'offscreen', 'TFC_E2E_INTERACTIVE': '0'})
                except (OSError, subprocess.SubprocessError) as error:
                    suite_failures.append(f'Unit tests: {error}')
            if run_e2e_tests:
                try:
                    run_in_shell([python, '-m', 'pytest', '-v', 'tests/end_to_end'], log,
                                 cwd=root, timeout=86400, keep_sudo=True, env={'TFC_E2E_INTERACTIVE': '1'})
                except (OSError, subprocess.SubprocessError) as error:
                    suite_failures.append(f'End-to-end tests: {error}')
            if suite_failures:
                raise RuntimeError('; '.join(suite_failures))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        failure = str(error)
    finally:
        clean_installation(snapshot, manager, directory)

    if failure is not None:
        print(f'FAIL: {configuration}: {failure}', flush=True)
        return False
    print(f'PASS: {configuration} installation, launch, and cleanup', flush=True)
    return True


def run_platform_tests(repository     : str,
                       key_hash       : str,
                       *,
                       run_unit_tests : bool,
                       run_e2e_tests  : bool,
                       ) -> int:
    """Run all five configurations automatically, verifying cleanup after each."""
    distro, manager = detect_platform()

    configurations = ('tcb-source', 'tcb-destination', 'relay', 'local', 'dev')

    print(f'Distribution: {distro}\nPackage manager: {manager}\nRepository: {repository}')
    print('Configurations: ' + ', '.join(configurations))
    print(f'Dev unit tests: {run_unit_tests}; dev end-to-end tests: {run_e2e_tests}')

    if os.geteuid() == 0:
        raise RuntimeError('Run as the desktop user, with sudo access, rather than as root.')
    for program in ('sudo', 'bash', manager):
        if shutil.which(program) is None:
            raise RuntimeError(f'Required command is unavailable: {program}')
    if not (os.environ.get('DISPLAY') or os.environ.get('WAYLAND_DISPLAY') or os.environ.get('QT_QPA_PLATFORM')):
        raise RuntimeError('Run in a desktop session so the launch checks can initialize Qt.')

    # Fetch before sudo or machine changes. An offline helper fails harmlessly here.
    directory = Path(tempfile.mkdtemp(prefix='tfc-platform-', dir='/var/tmp'))
    print(f'Logs and recovery backups: {directory}', flush=True)
    installer = download_installer(repository, key_hash, directory)
    subprocess.run(['sudo', '-v'], check=True)

    failures = []
    for configuration in configurations:
        work = directory / configuration
        work.mkdir(mode=0o700)
        try:
            passed = run_configuration_test(installer, manager, configuration, work,
                                            run_unit_tests=run_unit_tests, run_e2e_tests=run_e2e_tests)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            failures.append(configuration)
            print(f'FAIL: {configuration}: {error}', flush=True)
            # A failed snapshot or cleanup must not affect the next configuration.
            break
        if not passed:
            failures.append(configuration)
    print(f'\nResults and logs: {directory}')
    return 1 if failures else 0

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                   Main                                    │
# └───────────────────────────────────────────────────────────────────────────┘

def main() -> int:
    """\
    test_platform.py is a utility that is separately downloaded from the Dulwich LAN repository.
    It automates installation of each TFC configuration (TCB, Relay, Local Testing and Dev configuration)
    during a single session, and optionally runs unit tests and/or end-to-end tests on that OS.
    """
    # Edit these two switches to include the test suites in the dev configuration.
    run_unittests = True
    run_e2e_tests = True

    # The server fills the key hash when serving the platform tester.
    repository = 'http://192.168.1.8:5002/maqp/tfc.git'
    key_hash   = '__TFC_SERVER_KEY_HASH__'

    try:
        if len(sys.argv) != 1:
            raise ValueError('This script takes no command-line arguments; edit the two test toggles in main.')
        return run_platform_tests(repository,
                                  key_hash,
                                  run_unit_tests = run_unittests,
                                  run_e2e_tests  = run_e2e_tests)
    except KeyboardInterrupt:
        print('\nPlatform testing interrupted. See the printed log directory for cleanup results.', file=sys.stderr)
        return 130
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'Platform testing failed: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
