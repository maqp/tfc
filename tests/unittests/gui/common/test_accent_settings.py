"""Test program-local accent caches and best-effort disk updates.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import json
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.common.crypto.keys.keys_symmetric import BufferKey
from src.gui.common.accent_settings import load_cached_accent_color, save_cached_accent_color
from src.gui.common.theme.colors import ACCENT


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class TestAccentColorValidation(unittest.TestCase):
    """Validate cache colors through the public loading boundary."""

    def test_invalid_colors_use_the_formatted_default(self) -> None:
        """Malformed cached colors cannot become stylesheet input."""
        for color in (None, 42, '', '#abc', '#gggggg', 'red; background: black'):
            with self.subTest(color=color):
                with TemporaryDirectory() as directory:
                    path = Path(directory) / 'settings.json'
                    path.write_text(json.dumps({'accent_color': color}), encoding='utf-8')
                    self.assertEqual(load_cached_accent_color(path, '#AABBCC'), '#aabbcc')
                    self.assertEqual(load_cached_accent_color(path, 'invalid'), ACCENT)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class TestAccentCache(unittest.TestCase):
    """Preserve program identity and existing settings across disk updates."""

    def setUp(self) -> None:
        """Create an isolated cache directory for each test."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'settings.json'

    def test_lowercase_color_round_trip_preserves_other_settings(self) -> None:
        """Update only the accent field in an existing cache."""
        self.path.write_text('{"future_setting": true}', encoding='utf-8')
        self.assertEqual(save_cached_accent_color(self.path, '#AABBCC'), '#aabbcc')
        self.assertEqual(load_cached_accent_color(self.path), '#aabbcc')
        self.assertEqual(json.loads(self.path.read_text(encoding='utf-8')),
                         {'accent_color': '#aabbcc', 'future_setting': True})
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_receiver_and_relay_caches_remain_independent(self) -> None:
        """Writing the Relay accent must leave the Receiver accent unchanged."""
        receiver_path = self.path.parent / 'receiver.json'
        relay_path = self.path.parent / 'relay.json'
        save_cached_accent_color(receiver_path, '#112233')
        save_cached_accent_color(relay_path, '#aabbcc')
        save_cached_accent_color(relay_path, '#445566')
        self.assertEqual(load_cached_accent_color(receiver_path), '#112233')
        self.assertEqual(load_cached_accent_color(relay_path), '#445566')

    def test_missing_cache_uses_default_without_creating_a_file(self) -> None:
        """Startup must not depend on a previously saved GUI cache."""
        self.assertEqual(load_cached_accent_color(self.path), ACCENT)
        self.assertFalse(self.path.exists())

    def test_relay_cache_requires_a_key_and_encrypts_saved_settings(self) -> None:
        """Keep Relay settings encrypted and leave them untouched without a key."""
        key = BufferKey()
        with patch('src.gui.common.accent_settings.RELAY_GUI_SETTINGS_PATH', self.path):
            self.assertEqual(save_cached_accent_color(self.path, '#AABBCC'), '#aabbcc')
            self.assertFalse(self.path.exists())
            self.assertEqual(load_cached_accent_color(self.path, '#112233'), '#112233')
            self.assertEqual(save_cached_accent_color(self.path, '#AABBCC', key), '#aabbcc')
            encrypted = self.path.read_bytes()
            self.assertNotIn(b'accent_color', encrypted)
            self.assertNotIn(b'#aabbcc', encrypted)
            self.assertEqual(load_cached_accent_color(self.path, buffer_key=key), '#aabbcc')
            self.assertEqual(save_cached_accent_color(self.path, '#445566'), '#445566')
            self.assertEqual(self.path.read_bytes(), encrypted)
            self.assertEqual(load_cached_accent_color(self.path), ACCENT)
            self.assertEqual(load_cached_accent_color(self.path, buffer_key=BufferKey()), ACCENT)

    def test_corrupt_caches_can_be_replaced(self) -> None:
        """Invalid JSON, UTF-8, and non-object records recover on the next save."""
        for record in (b'{', b'\xff', b'[]', b'null', b'42'):
            with self.subTest(record=record):
                self.path.write_bytes(record)
                self.assertEqual(load_cached_accent_color(self.path), ACCENT)
                self.assertEqual(save_cached_accent_color(self.path, '#123456'), '#123456')
                self.assertEqual(json.loads(self.path.read_text(encoding='utf-8')),
                                 {'accent_color': '#123456'})

    def test_save_creates_parent_directories_and_uses_default_for_invalid_color(self) -> None:
        """A fresh installation can save its first cache in a new directory."""
        path = self.path.parent / 'nested' / 'settings.json'
        self.assertEqual(save_cached_accent_color(path, 'invalid'), ACCENT)
        self.assertEqual(load_cached_accent_color(path), ACCENT)

    def test_unreadable_cache_does_not_interrupt_loading(self) -> None:
        """An operating-system read failure uses the caller's default."""
        with patch('src.gui.common.accent_settings.read_bounded_file', side_effect=PermissionError) as read:
            self.assertEqual(load_cached_accent_color(self.path, '#123456'), '#123456')
        read.assert_called_once()

    def test_failed_replace_preserves_old_cache_and_removes_temporary_file(self) -> None:
        """A failed atomic update must not destroy the last saved settings."""
        save_cached_accent_color(self.path, '#112233')
        with patch('src.gui.common.accent_settings.os.replace', side_effect=PermissionError):
            self.assertEqual(save_cached_accent_color(self.path, '#445566'), '#445566')
        self.assertEqual(load_cached_accent_color(self.path), '#112233')
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_failed_cleanup_does_not_interrupt_gui_operation(self) -> None:
        """A write failure followed by a cleanup failure remains best effort."""
        with (patch.object(Path, 'write_text', side_effect=PermissionError),
              patch.object(Path, 'unlink', side_effect=PermissionError)):
            self.assertEqual(save_cached_accent_color(self.path, '#445566'), '#445566')
        self.assertFalse(self.path.exists())


if __name__ == '__main__':
    unittest.main()
