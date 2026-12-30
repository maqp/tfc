"""Check native codec installation in both shell installers.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import re
import shutil
import subprocess
import sys
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory

from src.common.gateway import reed_solomon


PROJECT_ROOT = Path(__file__).resolve().parents[4]


class TestReedSolomonInstallation(unittest.TestCase):
    """Check that installation publishes a durable, independent copy."""

    def setUp(self) -> None:
        """Keep every generated artifact outside the working checkout."""
        directory = TemporaryDirectory(prefix='tfc-native-install-test-')
        self.addCleanup(directory.cleanup)
        self.root   = Path(directory.name)
        self.source = self.root / 'build.so'

        library = reed_solomon.reed_solomon.__file__
        assert library is not None
        shutil.copyfile(library, self.source)

    def test_both_installers_publish_an_independent_copy_and_stop_on_failure(self) -> None:
        """Check build and publication without running sudo or Cargo."""
        binary_dir = self.root / 'bin'
        binary_dir.mkdir()
        cargo = binary_dir / 'cargo-1.85'
        cargo.write_text('''#!/usr/bin/env bash
set -euo pipefail
[[ "$RUSTC" == /usr/bin/rustc-1.85 ]]
printf 'cargo %s %s\\n' "$PYO3_PYTHON" "$*" >> "$TFC_TEST_LOG"
[[ "$TFC_TEST_CASE" != failed ]] || exit 49
target_dir=''
while [[ $# -gt 0 ]]; do
    if [[ "$1" == --target-dir ]]; then target_dir="$2"; shift; fi
    shift
done
[[ -n "$target_dir" ]]
mkdir -p "$target_dir/release"
case "$TFC_TEST_CASE" in
    good | sync-failed | rename-failed ) cp "$TFC_TEST_LIBRARY" "$target_dir/release/libreed_solomon.so" ;;
    empty ) : > "$target_dir/release/libreed_solomon.so" ;;
    missing ) : ;;
esac
''')
        cargo.chmod(0o700)
        guards = '''
CARGO_ENV=(RUSTC=/usr/bin/rustc-1.85)
sudo() { printf 'sudo %s\\n' "$*" >> "$TFC_TEST_LOG"; "$@"; }
t_sudo() { printf 't_sudo %s\\n' "$*" >> "$TFC_TEST_LOG"; "$@"; }
sync() {
    printf 'sync %s\\n' "$*" >> "$TFC_TEST_LOG"
    [[ "$TFC_TEST_CASE" != sync-failed ]] && command sync "$@"
}
mv() {
    printf 'mv %s\\n' "$*" >> "$TFC_TEST_LOG"
    [[ "$TFC_TEST_CASE" != rename-failed ]] && command mv "$@"
}
build_reed_solomon_extension "$1" "$2" "$3"
printf 'INSTALLATION_COMPLETED\\n'
'''
        for installer in ('install/install.sh', 'dev/install_dev.sh'):
            match = re.search(r'^function build_reed_solomon_extension \{\n.*?^}',
                              (PROJECT_ROOT / installer).read_text(), re.MULTILINE | re.DOTALL)
            assert match is not None
            function = match.group()
            for runner in ('', 'sudo', 't_sudo'):
                for case in ('good', 'empty', 'missing', 'failed', 'sync-failed', 'rename-failed'):
                    with self.subTest(installer=installer, runner=runner, case=case):
                        project = self.root / f'{Path(installer).stem}-{runner or "local"}-{case}'
                        log     = project / 'calls'
                        runtime = project / 'reed_solomon/libreed_solomon.so'
                        output  = runtime.parent / 'target/release/libreed_solomon.so'

                        output.parent.mkdir(parents=True)
                        if case == 'failed':
                            shutil.copyfile(self.source, output)
                        else:
                            runtime.write_bytes(b'previous installation')
                            previous_inode = runtime.stat().st_ino
                        environment = dict(os.environ, PATH=f'{binary_dir}{os.pathsep}{os.environ["PATH"]}',
                                           CARGO_BIN=str(cargo),
                                           TFC_TEST_CASE=case, TFC_TEST_LOG=str(log),
                                           TFC_TEST_LIBRARY=str(self.source), CARGO_TARGET_DIR=str(self.root / 'other-cache'))
                        result = subprocess.run(['bash', '-c', 'set -euo pipefail\n' + function + guards,
                                                 'test-install', str(project), sys.executable, runner], env=environment,
                                                capture_output=True, text=True, timeout=30)
                        calls = log.read_text()
                        self.assertIn(f'cargo {sys.executable} build --locked --offline --release', calls)
                        self.assertIn(f'--target-dir {project}/reed_solomon/target', calls)
                        self.assertFalse(list(runtime.parent.glob('.reed_solomon-*')))
                        if runner:
                            self.assertIn(f'{runner} env RUSTC=/usr/bin/rustc-1.85 PYO3_PYTHON={sys.executable}', calls)

                        if case == 'good':
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertIn('INSTALLATION_COMPLETED', result.stdout)
                            self.assertNotEqual(runtime.stat().st_ino, output.stat().st_ino)
                            self.assertEqual(runtime.stat().st_nlink, 1)
                            self.assertEqual(runtime.stat().st_mode & 0o777, 0o644)
                            output.write_bytes(b'\x7fELF')
                            self.assertEqual(runtime.read_bytes(), self.source.read_bytes())

                            publication = [line for line in calls.splitlines() if line.startswith(('sync ', 'mv '))]
                            self.assertEqual(len(publication), 3)
                            staged = Path(publication[0].removeprefix('sync -- '))
                            self.assertEqual(staged.parent, runtime.parent)
                            self.assertEqual(publication, [f'sync -- {staged}', f'mv -fT -- {staged} {runtime}',
                                                           f'sync -- {runtime.parent}'])
                        else:
                            self.assertNotEqual(result.returncode, 0)
                            self.assertNotIn('INSTALLATION_COMPLETED', result.stdout)
                            if case == 'failed':
                                self.assertFalse(runtime.exists())
                            else:
                                self.assertEqual(runtime.read_bytes(), b'previous installation')
                                self.assertEqual(runtime.stat().st_ino, previous_inode)
                            if case in ('failed', 'missing', 'empty'):
                                self.assertIn('Reed-Solomon extension build', result.stderr)
                                self.assertNotIn('sync --', calls)
                            else:
                                self.assertIn('Reed-Solomon extension could not be installed', result.stderr)


if __name__ == '__main__':
    unittest.main()
