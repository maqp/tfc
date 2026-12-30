"""Test desktop file reveal without launching external programs.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import json
import subprocess
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.gui.common.file_manager import open_file_in_disposable_vm, reveal_file_in_manager


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class TestFileManager(unittest.TestCase):
    """Reveal the requested file using one detached command and no shell."""

    def setUp(self) -> None:
        """Create distinct files, including a filename with shell metacharacters."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name).resolve()
        self.alice_file = self.directory / 'Alice.txt'
        self.bob_file = self.directory / 'Bob ; $(echo unsafe) "ä".txt'
        self.alice_file.write_bytes(b'Alice')
        self.bob_file.write_bytes(b'Bob')
        self.launch = self.enterContext(patch('src.gui.common.file_manager.subprocess.Popen'))

    def assert_launch(self, command: list[str]) -> None:
        """Require one launch with exact arguments and disconnected streams."""
        self.launch.assert_called_once_with(command,
                                            stdin=subprocess.DEVNULL,
                                            stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL,
                                            start_new_session=True)

    def test_disposable_vm_opens_exact_file_with_detached_view_only_command(self) -> None:
        """Pass shell metacharacters literally to the Qubes view-only command."""
        self.assertTrue(open_file_in_disposable_vm(self.bob_file))
        self.assert_launch(['qvm-open-in-dvm', '--view-only', '--', str(self.bob_file)])

    def test_disposable_vm_rejects_missing_files_and_directories(self) -> None:
        """Require a regular file before starting a disposable VM."""
        for path in (self.directory / 'missing.txt', self.directory):
            with self.subTest(path=path):
                self.assertFalse(open_file_in_disposable_vm(path))
        self.launch.assert_not_called()

    def test_disposable_vm_file_check_failure_prevents_launch(self) -> None:
        """Report an inaccessible file without starting an external command."""
        with patch.object(Path, 'is_file', side_effect=OSError):
            self.assertFalse(open_file_in_disposable_vm(self.bob_file))
        self.launch.assert_not_called()

    def test_disposable_vm_launch_failure_returns_false(self) -> None:
        """Report failure when the Qubes executable cannot be started."""
        self.launch.side_effect = OSError
        self.assertFalse(open_file_in_disposable_vm(self.bob_file))
        self.assert_launch(['qvm-open-in-dvm', '--view-only', '--', str(self.bob_file)])

    def test_native_platform_commands_select_only_requested_file(self) -> None:
        """macOS and Windows must select Bob's file without substituting Alice's."""
        for platform, prefix in (('darwin', ['open', '-R']),
                                 ('win32', ['explorer.exe', '/select,'])):
            with self.subTest(platform=platform):
                self.launch.reset_mock()
                with patch('src.gui.common.file_manager.sys.platform', platform):
                    self.assertTrue(reveal_file_in_manager(str(self.bob_file)))
                self.assert_launch(prefix + [str(self.bob_file)])

    def test_linux_dbus_selects_exact_file_uri(self) -> None:
        """Prefer ShowItems and encode the selected file as one URI array item."""
        with (patch('src.gui.common.file_manager.sys.platform', 'linux'),
              patch('src.gui.common.file_manager.shutil.which', return_value='/usr/bin/gdbus') as which):
            self.assertTrue(reveal_file_in_manager(self.bob_file))
        which.assert_called_once_with('gdbus')
        command = ['/usr/bin/gdbus', 'call', '--session',
                   '--dest', 'org.freedesktop.FileManager1',
                   '--object-path', '/org/freedesktop/FileManager1',
                   '--method', 'org.freedesktop.FileManager1.ShowItems',
                   json.dumps([self.bob_file.as_uri()]), '']
        self.assert_launch(command)
        self.assertEqual(json.loads(self.launch.call_args.args[0][-2]), [self.bob_file.as_uri()])

    def test_linux_fallback_priority_and_exact_target(self) -> None:
        """Prefer Nautilus, then Dolphin, then opening only the parent directory."""
        cases = (({'nautilus', 'dolphin', 'xdg-open'},
                  ['/usr/bin/nautilus', '--select', str(self.bob_file)], ['gdbus', 'nautilus']),
                 ({'dolphin', 'xdg-open'},
                  ['/usr/bin/dolphin', '--select', str(self.bob_file)], ['gdbus', 'nautilus', 'dolphin']),
                 ({'xdg-open'},
                  ['/usr/bin/xdg-open', str(self.directory)], ['gdbus', 'nautilus', 'dolphin', 'xdg-open']))
        for available, command, lookups in cases:
            with self.subTest(available=available):
                self.launch.reset_mock()
                with (patch('src.gui.common.file_manager.sys.platform', 'linux'),
                      patch('src.gui.common.file_manager.shutil.which',
                            side_effect=lambda name: f'/usr/bin/{name}' if name in available else None) as which):
                    self.assertTrue(reveal_file_in_manager(self.bob_file))
                self.assert_launch(command)
                self.assertEqual([call.args[0] for call in which.call_args_list], lookups)

    def test_no_available_file_manager_returns_false_without_launch(self) -> None:
        """Report unavailable desktop tools without running another command."""
        with (patch('src.gui.common.file_manager.sys.platform', 'linux'),
              patch('src.gui.common.file_manager.shutil.which', return_value=None)):
            self.assertFalse(reveal_file_in_manager(self.bob_file))
        self.launch.assert_not_called()

    def test_missing_files_and_directories_do_not_launch(self) -> None:
        """Only existing regular files are eligible for selection."""
        for path in (self.directory / 'missing.txt', self.directory):
            with self.subTest(path=path):
                self.assertFalse(reveal_file_in_manager(path))
        self.launch.assert_not_called()

    def test_symlink_selects_resolved_target(self) -> None:
        """Resolve a file link before selecting its target in the desktop."""
        link = self.directory / 'linked-file'
        link.symlink_to(self.bob_file)
        with patch('src.gui.common.file_manager.sys.platform', 'darwin'):
            self.assertTrue(reveal_file_in_manager(link))
        self.assert_launch(['open', '-R', str(self.bob_file)])

    def test_unresolvable_path_does_not_launch(self) -> None:
        """An operating-system path-resolution failure prevents file reveal."""
        with patch.object(Path, 'resolve', side_effect=OSError):
            self.assertFalse(reveal_file_in_manager(self.bob_file))
        self.launch.assert_not_called()

    def test_launch_failure_returns_false(self) -> None:
        """A disappeared or inaccessible executable reports a failed reveal."""
        self.launch.side_effect = OSError
        with patch('src.gui.common.file_manager.sys.platform', 'darwin'):
            self.assertFalse(reveal_file_in_manager(self.bob_file))
        self.assert_launch(['open', '-R', str(self.bob_file)])


if __name__ == '__main__':
    unittest.main()
