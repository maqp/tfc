"""Test Receiver contrast, accent updates, and preservation of rendered conversation state.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from contextlib import ExitStack
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication

from src.gui.common.theme.colors import ACCENT, accent_palette, contrast_color, grayscale_contrast_color
from src.gui.common.widgets.dialogs import AboutPopover
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.common import DEFAULT_MESSAGE_TEXT_CONTRAST, MESSAGE_TEXT_BACKGROUND_GRAY
from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow


class TestReceiverMessageStyle(unittest.TestCase):
    """Use real page widgets and mock the separate renderer and authenticated settings boundary."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep the Qt application alive across page graphs."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Observe rendering without replacing the actual styling code or transcript."""
        patches = ExitStack()
        self.addCleanup(patches.close)
        self.render = patches.enter_context(patch.object(ReceiverMainWindow,
                                                         ReceiverMainWindow._render_active_conversation.__name__))
        self.window = ReceiverMainWindow()
        self.backend = Mock(spec=ReceiverBackend)
        self.backend.settings = Mock(message_text_contrast=37)
        self.style = patches.enter_context(patch.object(self.window._messages,
                                                        self.window._messages.setStyleSheet.__name__,
                                                        wraps=self.window._messages.setStyleSheet))

    def tearDown(self) -> None:
        """Release the page and its optional popovers."""
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_page_applies_default_contrast_without_rendering_or_backend_calls(self) -> None:
        """Construction uses the shared default palette and does not try to load authenticated conversation data."""
        self.assertEqual(self.window._message_text_contrast(), DEFAULT_MESSAGE_TEXT_CONTRAST)
        self.assertEqual(self.window._applied_message_style_signature, (DEFAULT_MESSAGE_TEXT_CONTRAST, ACCENT))
        self.assertIn(grayscale_contrast_color(DEFAULT_MESSAGE_TEXT_CONTRAST, MESSAGE_TEXT_BACKGROUND_GRAY),
                      self.window._messages.styleSheet())
        self.render.assert_not_called()
        self.window.apply_message_text_contrast()
        self.style.assert_not_called()
        self.render.assert_not_called()

    def test_text_and_timestamp_colors_follow_saved_contrast_and_each_actual_bubble_background(self) -> None:
        """Zero contrast blends into each surface; timestamps cap at 50 while message text follows full contrast."""
        self.window._backend = self.backend
        for contrast in (0, 37, 73, 100):
            with self.subTest(contrast=contrast):
                self.backend.settings.message_text_contrast = contrast
                self.assertEqual(self.window._message_text_color(),
                                 grayscale_contrast_color(contrast, MESSAGE_TEXT_BACKGROUND_GRAY))
                self.assertEqual(self.window.message_timestamp_color(),
                                 grayscale_contrast_color(min(contrast, 50), MESSAGE_TEXT_BACKGROUND_GRAY))
                for background in ('#0e8071', '#303030'):
                    with self.subTest(background=background):
                        self.assertEqual(self.window.message_bubble_text_color(background),
                                         contrast_color(contrast, background))
                        self.assertEqual(self.window.message_bubble_timestamp_color(background),
                                         contrast_color(min(contrast, 50), background))

    def test_html_wrapper_preserves_renderer_markup_and_uses_current_saved_color(self) -> None:
        """Styling wraps the renderer's existing HTML without dropping message links or formatting."""
        self.window._backend = self.backend
        html = '<p><a href="tfc-timestamp:2026-01-01">12:00</a> Alice &amp; Bob</p>'
        expected = grayscale_contrast_color(37, MESSAGE_TEXT_BACKGROUND_GRAY)
        self.assertEqual(self.window.message_html(html), f'<div style="color:{expected};">{html}</div>')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_changed_contrast_rerenders_once_with_scroll_preserved_and_unchanged_palette_is_idle(self) -> None:
        """Inline bubble colors must update when settings change, without duplicate renders on repeated polling."""
        self.window._backend = self.backend
        self.window.apply_message_text_contrast()
        self.style.assert_called_once()
        self.render.assert_called_once_with(preserve_scroll=True)
        self.assertEqual(self.window._applied_message_style_signature, (37, ACCENT))
        self.assertIn(f'selection-color: {contrast_color(37, ACCENT)}', self.window._messages.styleSheet())
        self.window.apply_message_text_contrast()
        self.assertEqual(self.style.call_count, 1)
        self.assertEqual(self.render.call_count, 1)
        self.backend.settings.message_text_contrast = 73
        self.window.apply_message_text_contrast()
        self.assertEqual(self.style.call_count, 2)
        self.assertEqual(self.render.call_count, 2)
        self.render.assert_called_with(preserve_scroll=True)

    def test_accent_change_applies_one_palette_to_all_surfaces_and_open_about_popover(self) -> None:
        """A changed accent restyles selection and inline bubbles even when contrast stays unchanged."""
        self.window._backend = self.backend
        self.window.apply_message_text_contrast()
        self.render.reset_mock()
        popover = AboutPopover(self.window)
        self.window._about_popover = popover
        surfaces = (self.window._profiles, self.window._conversations, self.window._printed_psk_import, popover)
        with ExitStack() as patches:
            updates = [patches.enter_context(patch.object(surface, surface.set_accent_color.__name__,
                                                          wraps=surface.set_accent_color))
                       for surface in surfaces]
            self.window.set_accent_color('#2468ac')
            accent = accent_palette('#2468ac')[0]
            self.assertEqual(self.window._accent_color, accent)
            for update in updates:
                update.assert_called_once_with(accent)
        self.render.assert_called_once_with(preserve_scroll=True)
        self.assertIn(f'selection-background-color: {accent}', self.window._messages.styleSheet())
        self.assertIn(f'selection-color: {contrast_color(37, accent)}', self.window._messages.styleSheet())
        self.assertIn(accent, self.window._printed_psk_import._psk_scroll_area.styleSheet())

    def test_accent_without_backend_or_about_popover_restyles_without_loading_messages(self) -> None:
        """Presentation remains configurable before authentication and with no optional dialog open."""
        self.window.set_accent_color('#2468ac')
        self.style.assert_called_once()
        self.render.assert_not_called()
        self.assertEqual(self.window._applied_message_style_signature,
                         (DEFAULT_MESSAGE_TEXT_CONTRAST, accent_palette('#2468ac')[0]))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_saved_contrast_change_with_no_active_selection_does_not_render_another_conversation(self) -> None:
        """Attaching settings is insufficient to render if the active window has been cleared."""
        self.window._backend = self.backend
        self.window._conversation_state.active_uid = None
        self.window.apply_message_text_contrast()
        self.style.assert_called_once()
        self.render.assert_not_called()
        self.assertEqual(self.window._applied_message_style_signature, (37, ACCENT))


if __name__ == '__main__':
    unittest.main()
