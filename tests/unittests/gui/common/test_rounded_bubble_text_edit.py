"""Test transcript bubble rendering and timestamp tooltip identity.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from datetime import datetime
from typing import cast, ClassVar, Optional as O
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QAbstractAnimation, QCoreApplication, QEvent, QPoint, QPointF, QRectF, Qt, QTimer
from PySide6.QtGui import QAction, QColor, QContextMenuEvent, QMouseEvent, QTextCursor, QTextOption
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QMenu, QTextEdit, QWidget

from src.gui.common.message_bubbles import MESSAGE_EXPIRY_LINK_PREFIX, message_bubble_html, message_revisions_link, timestamp_tooltip_html
from src.gui.common.rounded_bubble_text_edit import RoundedBubbleTextEdit
from src.gui.common.theme.colors import BG_INPUT_FIELD


class TestRoundedBubbleTextEdit(unittest.TestCase):
    """Use real rich-text documents and mock only the platform tooltip boundary."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application during document rendering and widget cleanup."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Construct an owned transcript with the application's canvas color."""
        self.owner = QWidget()
        self.messages = RoundedBubbleTextEdit(self.owner)
        self.messages.resize(700, 300)
        self.messages.setStyleSheet(f'QTextEdit {{ background: {BG_INPUT_FIELD}; border: none; }}')
        self.addCleanup(self.cleanup_widgets)

    def cleanup_widgets(self) -> None:
        """Release documents and viewports between tests."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def show_transcript(self, markup: str) -> None:
        """Lay out real HTML before checking paint output or pointer positions."""
        self.messages.setHtml(markup)
        self.owner.show()
        self.messages.show()
        self.app.processEvents()

    @staticmethod
    def bubble(content: str, *, whisper: bool = False, text_color: str = '#eeeeee', outgoing: bool = False) -> str:
        """Create ordinary application bubble markup for rendering fixtures."""
        return message_bubble_html(content_html=content, timestamp_html='14:02:31', outgoing=outgoing,
                                   background='#0e8071', text_color=text_color, whisper=whisper)

    def point_to_text(self, text: str) -> QPoint:
        """Locate a character in the actual laid-out document rather than guessing pixels."""
        cursor = self.messages.document().find(text)
        self.assertFalse(cursor.isNull())
        cursor.setPosition(cursor.selectionStart() + 1)
        return self.messages.cursorRect(cursor).center() + QPoint(2, 0)

    def move_pointer(self, position: QPoint) -> QPoint:
        """Deliver the Qt mouse event using consistent viewport and global coordinates."""
        viewport = self.messages.viewport()
        global_position = viewport.mapToGlobal(position)
        event = QMouseEvent(QEvent.Type.MouseMove, QPointF(position), QPointF(global_position),
                            Qt.MouseButton.NoButton, Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier)
        QApplication.sendEvent(viewport, event)
        return global_position

    # noinspection PyProtectedMember
    def show_message_menu(self,
                          *,
                          delete_at    : int    = 0,
                          sent_actions : bool   = True,
                          message_id   : bytes  = b'EDIT0001',
                          forward_text : O[str] = None,
                          ) -> QMenu:
        """Open a real message menu at text inside its laid-out bubble."""
        self.show_transcript(message_bubble_html(
            content_html='Menu target', timestamp_html='14:02:31', outgoing=sent_actions,
            background='#0e8071', text_color='#eeeeee', delete_at=delete_at,
            sent_actions=sent_actions, message_id=message_id, forward_text=forward_text))
        point = self.point_to_text('Menu target')
        event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point,
                                  self.messages.viewport().mapToGlobal(point))
        event.ignore()
        self.messages.contextMenuEvent(event)
        self.assertTrue(event.isAccepted())
        menu = self.messages._message_context_menu
        assert menu is not None
        self.assertTrue(menu.isVisible())
        return menu

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_bubble_emojis_grow_in_both_font_units_and_text_presentation_stays_unchanged(self) -> None:
        """Enlarge complete emoji graphemes without enlarging ordinary text or text-style symbols."""
        for unit, size in (('px', 20), ('pt', 15)):
            with self.subTest(unit=unit):
                content = f'<span style="font-size: {size}{unit};">Text 😀 👍🏽 ❤︎ ©</span>'
                self.show_transcript('<p>Outside 😀</p>' + self.bubble(content))
                emojis = list(self.messages._bubble_emoji_cursors())
                self.assertEqual([cursor.selectedText() for cursor, _ in emojis], ['😀', '👍🏽'])
                for cursor, background in emojis:
                    self.assertEqual(background, QColor('#0e8071'))
                    font = cursor.charFormat().font()
                    self.assertEqual(font.pixelSize() if unit == 'px' else font.pointSizeF(), size * 1.2)
                for text in ('Text', '❤︎', '©'):
                    cursor = self.messages.document().find(text)
                    font = cursor.charFormat().font()
                    self.assertEqual(font.pixelSize() if unit == 'px' else font.pointSizeF(), size)
                outside = self.messages.document().find('😀')
                default = self.messages.document().defaultFont()
                self.assertEqual(outside.charFormat().font().resolve(default).pointSizeF(), default.pointSizeF())
                self.assertFalse(self.messages.document().isUndoAvailable())

    def test_missing_monochrome_font_skips_the_emoji_rendering_probe(self) -> None:
        """Keep normal emoji parsing when the fallback font is unavailable."""
        with patch('src.gui.common.rounded_bubble_text_edit.QFontDatabase.hasFamily', return_value=False) as family, \
             patch('src.gui.common.rounded_bubble_text_edit.QImage.constBits') as pixels:
            self.show_transcript(self.bubble('Text 😀'))
        family.assert_called_once_with('Noto Emoji')
        pixels.assert_not_called()
        flags = self.messages.document().defaultTextOption().flags()
        self.assertFalse(flags & QTextOption.Flag.DisableEmojiParsing)

    def test_monochrome_fallback_replaces_only_blank_emojis_and_preserves_font_sizes(self) -> None:
        """Use the installed fallback only when the system probe paints no pixels."""
        for probe_pixels in (b'\x00\x00', b'\x00\x01'):
            for unit, size in (('px', 20), ('pt', 15)):
                with self.subTest(probe_pixels=probe_pixels, unit=unit):
                    # Reset document options so each case starts with normal Qt emoji parsing.
                    self.messages.document().setDefaultTextOption(QTextOption())
                    content = f'<span style="font-size: {size}{unit};">Text 😀</span>'
                    with patch('src.gui.common.rounded_bubble_text_edit.QFontDatabase.hasFamily', return_value=True), \
                         patch('src.gui.common.rounded_bubble_text_edit.QImage.constBits', return_value=probe_pixels) as pixels:
                        self.show_transcript('<p>Outside 😀</p>' + self.bubble(content))
                    pixels.assert_called_once_with()
                    fallback = not any(probe_pixels)
                    flags    = self.messages.document().defaultTextOption().flags()
                    self.assertEqual(bool(flags & QTextOption.Flag.DisableEmojiParsing), fallback)
                    emojis = list(self.messages._bubble_emoji_cursors())
                    self.assertEqual(len(emojis), 1)
                    font = emojis[0][0].charFormat().font()
                    self.assertEqual(font.pixelSize() if unit == 'px' else font.pointSizeF(), size * 1.2)
                    self.assertEqual(font.families() == ['Noto Emoji'], fallback)
                    text = self.messages.document().find('Text').charFormat().font()
                    self.assertEqual(text.pixelSize() if unit == 'px' else text.pointSizeF(), size)
                    self.assertNotEqual(text.families(), ['Noto Emoji'])
                    outside = self.messages.document().find('😀').charFormat().font()
                    self.assertNotEqual(outside.families(), ['Noto Emoji'])
                    self.assertFalse(self.messages.document().isUndoAvailable())

    def test_named_anchors_preserve_full_flag_and_zwj_graphemes(self) -> None:
        """Keep formatting boundaries from splitting shaped emoji sequences at an HTML anchor."""
        flag = '🏴\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f'
        self.show_transcript(self.bubble(f'<a name="flag">{flag}</a> <a name="pair">🫱🏿‍🫲🏻</a>'))
        emojis = list(self.messages._bubble_emoji_cursors())
        self.assertEqual([cursor.selectedText() for cursor, _ in emojis], [flag, '🫱🏿‍🫲🏻'])
        for (cursor, _), anchor in zip(emojis, ('flag', 'pair')):
            for position in range(cursor.selectionStart() + 1, cursor.selectionEnd() + 1):
                character = QTextCursor(self.messages.document())
                character.setPosition(position)
                self.assertIn(anchor, character.charFormat().anchorNames())

    def test_contrast_dims_only_visible_unselected_emojis_and_clamps_the_setting(self) -> None:
        """Blend color glyphs into their bubble while preserving selected text and distant messages."""
        self.show_transcript(self.bubble('Text 😀 👍🏽') + '<p>Spacer</p>' * 30 + self.bubble('Far away 😀'))
        bar = self.messages.verticalScrollBar()
        bar.setValue(0)
        self.messages.set_emoji_contrast(150)
        full = self.messages.viewport().grab().toImage()
        self.assertEqual(self.messages._emoji_contrast, 1.0)
        self.messages.set_emoji_contrast(-10)
        dimmed = self.messages.viewport().grab().toImage()
        self.assertEqual(self.messages._emoji_contrast, 0.0)
        self.assertNotEqual(full, dimmed)
        visible = list(self.messages._bubble_emoji_cursors(visible_only=True))
        self.assertEqual([cursor.selectedText() for cursor, _ in visible], ['😀', '👍🏽'])
        self.messages.set_emoji_contrast(50)
        self.assertEqual(self.messages._emoji_contrast, 0.5)
        cursor = visible[0][0]
        self.messages.setTextCursor(cursor)
        selected_dimmed = self.messages.viewport().grab().toImage()
        self.messages.set_emoji_contrast(100)
        selected_full = self.messages.viewport().grab().toImage()
        rect = self.messages.cursorRect(cursor)
        start = QTextCursor(cursor)
        start.setPosition(cursor.selectionStart())
        rect = rect.united(self.messages.cursorRect(start))
        self.assertEqual(selected_dimmed.copy(rect), selected_full.copy(rect))

    def test_search_pulse_brightens_darkens_and_restores_only_the_selected_bubble(self) -> None:
        """Animate duplicate-message targeting without changing neighboring bubbles or the document."""
        self.messages.setReadOnly(True)
        markup = '<p>Conversation</p>' + ''.join(
            f'<a name="message-search-{index}"></a>'
            + self.bubble('Identical message', outgoing=bool(index % 2), whisper=index == 2)
            for index in range(3))
        self.show_transcript(markup)
        original_html = self.messages.toHtml()
        revision      = self.messages.document().revision()
        baseline      = self.messages.viewport().grab().toImage()
        rects         = [rect for rect, _outline in self.messages._bubble_frame_rects()]
        self.assertEqual(len(rects), 3)
        points = [QPoint(int(rect.left() + 20), int(rect.top() + 2)) for rect in rects]

        self.messages.highlight_message('message-search-1')
        animation = self.messages._message_highlight_animation
        self.assertEqual(animation.duration(), 1000)
        self.assertEqual(animation.state(), QAbstractAnimation.State.Running)
        self.assertIsNotNone(self.messages._message_highlight_frame)
        self.assertEqual(self.messages.viewport().grab().toImage(), baseline)

        for elapsed, brighter in ((400, True), (650, False)):
            with self.subTest(elapsed=elapsed):
                animation.setCurrentTime(elapsed)
                image = self.messages.viewport().grab().toImage()
                before, after = baseline.pixelColor(points[1]), image.pixelColor(points[1])
                before_rgb = (before.red(), before.green(), before.blue())
                after_rgb  = (after.red(), after.green(), after.blue())
                for original, changed in zip(before_rgb, after_rgb):
                    if brighter:
                        self.assertGreater(changed, original)
                    else:
                        self.assertLess(changed, original)
                for index in (0, 2):
                    self.assertEqual(image.pixelColor(points[index]), baseline.pixelColor(points[index]))
                for rect in rects:
                    corner = rect.toAlignedRect().topLeft()
                    self.assertEqual(image.pixelColor(corner), baseline.pixelColor(corner))
                self.assertEqual(self.messages.toHtml(), original_html)
                self.assertEqual(self.messages.document().revision(), revision)

        animation.setCurrentTime(1000)
        self.assertEqual(animation.state(), QAbstractAnimation.State.Stopped)
        self.assertIsNone(self.messages._message_highlight_frame)
        self.assertEqual(self.messages._message_highlight_strength, 0.0)
        self.assertEqual(self.messages.viewport().grab().toImage(), baseline)

    def test_repeated_search_selection_restarts_the_pulse_on_the_new_bubble(self) -> None:
        """Move the highlight between identical bodies and finish through Qt's timer."""
        self.show_transcript('<a name="first"></a>' + self.bubble('Same message')
                             + '<a name="second"></a>' + self.bubble('Same message', outgoing=True))
        self.messages.highlight_message('first')
        first_frame = self.messages._message_highlight_frame
        animation   = self.messages._message_highlight_animation
        animation.setCurrentTime(400)
        self.messages.highlight_message('second')
        self.assertIsNotNone(self.messages._message_highlight_frame)
        self.assertIsNot(self.messages._message_highlight_frame, first_frame)
        self.assertEqual(animation.currentTime(), 0)
        self.assertEqual(self.messages._message_highlight_strength, 0.0)
        QTest.qWait(1100)
        self.assertEqual(animation.state(), QAbstractAnimation.State.Stopped)
        self.assertIsNone(self.messages._message_highlight_frame)

    def test_missing_and_non_bubble_anchors_leave_no_highlight(self) -> None:
        """Ignore stale search anchors and event rows without guessing another bubble."""
        self.show_transcript('<a name="message"></a>' + self.bubble('Message')
                             + '<p><a name="event"></a>Event row</p>')
        for anchor in ('missing', 'event'):
            with self.subTest(anchor=anchor):
                self.messages.highlight_message('message')
                self.messages.highlight_message(anchor)
                self.assertIsNone(self.messages._message_highlight_frame)
                self.assertEqual(self.messages._message_highlight_animation.state(), QAbstractAnimation.State.Stopped)

    def test_transcript_replacement_and_hiding_cancel_an_active_pulse(self) -> None:
        """Discard the old frame before replacing or hiding its transcript."""
        for change in ('replace', 'hide'):
            with self.subTest(change=change):
                self.show_transcript('<a name="message"></a>' + self.bubble('Message'))
                self.messages.highlight_message('message')
                self.messages._message_highlight_animation.setCurrentTime(400)
                if change == 'replace':
                    self.messages.setHtml('<p>Different conversation</p>')
                    self.assertEqual(self.messages.toPlainText(), 'Different conversation')
                else:
                    self.messages.hide()
                self.assertIsNone(self.messages._message_highlight_frame)
                self.assertEqual(self.messages._message_highlight_strength, 0.0)
                self.assertEqual(self.messages._message_highlight_animation.state(), QAbstractAnimation.State.Stopped)

    def test_normal_bubble_rounds_all_four_visible_corners(self) -> None:
        """Mask square table corners while retaining the filled message body."""
        self.show_transcript(self.bubble('Four rounded corners'))
        # noinspection PyProtectedMember
        frames = self.messages._bubble_frame_rects()
        self.assertEqual(len(frames), 1)
        rect, outline = frames[0]
        self.assertIsNone(outline)
        bubble = rect.toAlignedRect()
        image = self.messages.viewport().grab().toImage()
        for point in (bubble.topLeft(), bubble.topRight(), bubble.bottomLeft(), bubble.bottomRight()):
            self.assertEqual(image.pixelColor(point), QColor(BG_INPUT_FIELD))
        self.assertEqual(image.pixelColor(bubble.left() + 20, bubble.top() + 2), QColor('#0e8071'))

    def test_whisper_outline_uses_each_bubbles_own_color_and_has_gaps(self) -> None:
        """Whisper markers must not migrate to ordinary messages or another whisper."""
        for outgoing in (False, True):
            with self.subTest(outgoing=outgoing):
                self.show_transcript(self.bubble('Normal', outgoing=outgoing)
                                     + self.bubble('Alice whisper', whisper=True, text_color='#ff0000', outgoing=outgoing)
                                     + self.bubble('Bob whisper', whisper=True, text_color='#0000ff', outgoing=outgoing))
                # noinspection PyProtectedMember
                frames = self.messages._bubble_frame_rects()
                self.assertEqual([color for _rect, color in frames], [None, QColor('#ff0000'), QColor('#0000ff')])
                image = self.messages.viewport().grab().toImage()
                for rect, color in frames[1:]:
                    bubble = rect.toAlignedRect()
                    pixels = [image.pixelColor(x, bubble.top() + 1)
                              for x in range(bubble.left() + 15, bubble.right() - 15)]
                    self.assertIn(color, pixels)
                    self.assertIn(QColor('#0e8071'), pixels)
                    other = QColor('#0000ff') if color == QColor('#ff0000') else QColor('#ff0000')
                    self.assertNotIn(other, pixels)

    def test_nested_filled_content_is_not_painted_as_another_bubble(self) -> None:
        """A filled file/content table inside a bubble must not get a second rounded mask."""
        nested = '<table bgcolor="#ff0000"><tr><td>Nested file metadata</td></tr></table>'
        self.show_transcript(self.bubble(nested))
        # noinspection PyProtectedMember
        frames = self.messages._bubble_frame_rects()
        self.assertEqual(len(frames), 1)
        self.assertIsNone(frames[0][1])
        self.assertIn('Nested file metadata', self.messages.toPlainText())

    def test_scrolling_clips_hidden_bubbles_and_preserves_rounded_corners(self) -> None:
        """Only viewport-intersecting message frames participate in rendering."""
        self.show_transcript(''.join(self.bubble(f'Message {index}') for index in range(20)))
        self.messages.verticalScrollBar().setValue(self.messages.verticalScrollBar().maximum() // 2)
        self.app.processEvents()
        # noinspection PyProtectedMember
        frames = self.messages._bubble_frame_rects()
        self.assertGreater(len(frames), 0)
        self.assertLess(len(frames), 20)
        viewport = QRectF(self.messages.viewport().rect())
        self.assertTrue(all(rect.intersects(viewport) for rect, _color in frames))
        bubble = next(rect.toAlignedRect() for rect, _color in frames
                      if rect.top() >= 0 and rect.bottom() < viewport.height())
        image = self.messages.viewport().grab().toImage()
        for point in (bubble.topLeft(), bubble.topRight(), bubble.bottomLeft(), bubble.bottomRight()):
            self.assertEqual(image.pixelColor(point), QColor(BG_INPUT_FIELD))

    def test_bubble_geometry_tracks_horizontal_and_vertical_scroll(self) -> None:
        """Wide transcripts must move their outline by both actual scrollbar offsets."""
        self.messages.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        self.show_transcript(self.bubble('Wide_' * 200) + self.bubble('Next_' * 200) * 20)
        # noinspection PyProtectedMember
        before = self.messages._bubble_frame_rects()[0][0]
        horizontal = self.messages.horizontalScrollBar()
        vertical = self.messages.verticalScrollBar()
        self.assertGreater(horizontal.maximum(), 10)
        self.assertGreater(vertical.maximum(), 10)
        horizontal.setValue(10)
        vertical.setValue(10)
        self.app.processEvents()
        # noinspection PyProtectedMember
        after = self.messages._bubble_frame_rects()[0][0]
        self.assertEqual(after, before.translated(-10, -10))

    def test_empty_document_has_no_bubble_masks(self) -> None:
        """An empty session and ordinary paragraphs remain free of bubble outlines."""
        for markup in ('', '<p>Session placeholder</p>'):
            with self.subTest(markup=markup):
                self.show_transcript(markup)
                # noinspection PyProtectedMember
                self.assertEqual(self.messages._bubble_frame_rects(), [])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_hover_switches_full_timestamp_and_hides_on_other_content(self) -> None:
        """Bob's timestamp must replace Alice's full date without retaining stale tooltip text."""
        alice = datetime(2026, 7, 16, 14, 2, 31)
        bob = datetime(2025, 12, 24, 9, 45, 3)
        markup = (timestamp_tooltip_html('Alice time', alice, '#999999') + '<br>'
                  + timestamp_tooltip_html('Bob time', bob, '#999999')
                  + '<br><a href="file:///unrelated">File link</a>')
        self.show_transcript(markup)
        with patch('src.gui.common.rounded_bubble_text_edit.QToolTip.showText') as show, \
                patch('src.gui.common.rounded_bubble_text_edit.QToolTip.hideText') as hide:
            for label, expected in (('Alice time', '2026-07-16 14:02:31'), ('Bob time', '2025-12-24 09:45:03')):
                show.reset_mock()
                point = self.point_to_text(label)
                global_point = self.move_pointer(point)
                show.assert_called_once_with(global_point, expected, self.messages.viewport())
                hide.assert_not_called()
            self.move_pointer(self.point_to_text('File link'))
            hide.assert_called_once_with()
            self.move_pointer(QPoint(600, 250))
            hide.assert_called_once_with()

    def test_leaving_hides_only_this_transcripts_active_timestamp(self) -> None:
        """Leave before hover is silent; leave after a timestamp hides the tooltip once."""
        self.show_transcript(timestamp_tooltip_html('Timestamp', datetime(2026, 7, 16, 14, 2, 31), '#999999'))
        with patch('src.gui.common.rounded_bubble_text_edit.QToolTip.showText') as show, \
                patch('src.gui.common.rounded_bubble_text_edit.QToolTip.hideText') as hide:
            QApplication.sendEvent(self.messages.viewport(), QEvent(QEvent.Type.Leave))
            hide.assert_not_called()
            self.move_pointer(self.point_to_text('Timestamp'))
            self.assertEqual(show.call_count, 1)
            QApplication.sendEvent(self.messages.viewport(), QEvent(QEvent.Type.Leave))
            QApplication.sendEvent(self.messages.viewport(), QEvent(QEvent.Type.Leave))
            hide.assert_called_once_with()

    def test_expiry_hover_formats_remaining_units_and_refreshes_without_pointer_movement(self) -> None:
        """Count down from the original deadline and omit empty duration units."""
        deadline = 300000
        self.show_transcript(f'<a href="{MESSAGE_EXPIRY_LINK_PREFIX}{deadline}">Timer</a>')
        point = self.point_to_text('Timer')
        global_point = self.messages.viewport().mapToGlobal(point)
        with patch('src.gui.common.rounded_bubble_text_edit.QCursor.pos',
                   side_effect=lambda: self.messages.viewport().mapToGlobal(point)), \
             patch('src.gui.common.rounded_bubble_text_edit.time.time', return_value=deadline - 93835) as clock, \
             patch('src.gui.common.rounded_bubble_text_edit.QToolTip.showText') as show, \
             patch('src.gui.common.rounded_bubble_text_edit.QToolTip.hideText') as hide:
            self.move_pointer(point)
            show.assert_called_once_with(global_point, 'Disappears in 1d 2h 3min 55s', self.messages.viewport())
            timer = self.messages._expiry_tooltip_timer
            self.assertTrue(timer.isActive())

            refresh = QSignalSpy(timer.timeout)
            clock.return_value = deadline - 93834
            self.assertTrue(refresh.wait(2000))
            self.assertEqual(show.call_args.args[1], 'Disappears in 1d 2h 3min 54s')
            for remaining, expected in ((86400, '1d 0s'), (3600, '1h 0s'), (60, '1min 0s'), (1, '1s')):
                with self.subTest(remaining=remaining):
                    clock.return_value = deadline - remaining
                    timer.timeout.emit()
                    self.assertEqual(show.call_args.args[1], 'Disappears in ' + expected)
            hide.assert_not_called()

            for now in (deadline, deadline + 1):
                with self.subTest(now=now):
                    clock.return_value = now
                    show.reset_mock()
                    self.move_pointer(point)
                    show.assert_not_called()
                    self.assertFalse(timer.isActive())
            hide.assert_called_once_with()

    def test_expiry_hover_rejects_malformed_deadlines(self) -> None:
        """Keep invalid internal expiry metadata out of the Qt timer callback."""
        self.show_transcript(f'<a href="{MESSAGE_EXPIRY_LINK_PREFIX}invalid">Timer</a>')
        point = self.point_to_text('Timer')
        with patch('src.gui.common.rounded_bubble_text_edit.QCursor.pos',
                   return_value=self.messages.viewport().mapToGlobal(point)), \
             patch('src.gui.common.rounded_bubble_text_edit.QToolTip.showText') as show:
            self.move_pointer(point)
            show.assert_not_called()
            timer = self.messages.findChild(QTimer)
            assert timer is not None
            self.assertFalse(timer.isActive())

    def test_expiry_hover_stops_when_pointer_leaves_or_transcript_changes(self) -> None:
        """Dismiss the countdown when the transcript closes, changes, or loses hover."""
        for transition in ('plain text', 'timestamp', 'timer pointer check', 'leave', 'hide', 'replace'):
            with self.subTest(transition=transition):
                self.show_transcript(f'<a href="{MESSAGE_EXPIRY_LINK_PREFIX}300000">Timer</a><br>Ordinary<br>'
                                     + timestamp_tooltip_html('Timestamp', datetime(2026, 1, 2), '#999999'))
                point = self.point_to_text('Timer')
                global_point = self.messages.viewport().mapToGlobal(point)
                with patch('src.gui.common.rounded_bubble_text_edit.QCursor.pos', return_value=global_point) as pointer, \
                     patch('src.gui.common.rounded_bubble_text_edit.time.time', return_value=200000), \
                     patch('src.gui.common.rounded_bubble_text_edit.QToolTip.showText') as show, \
                     patch('src.gui.common.rounded_bubble_text_edit.QToolTip.hideText') as hide:
                    self.move_pointer(point)
                    timer = self.messages.findChild(QTimer)
                    assert timer is not None
                    self.assertTrue(timer.isActive())
                    show.reset_mock()
                    if transition == 'plain text':
                        self.move_pointer(self.point_to_text('Ordinary'))
                    elif transition == 'timestamp':
                        self.move_pointer(self.point_to_text('Timestamp'))
                    elif transition == 'timer pointer check':
                        pointer.return_value = self.messages.viewport().mapToGlobal(self.point_to_text('Ordinary'))
                        timer.timeout.emit()
                    elif transition == 'leave':
                        QApplication.sendEvent(self.messages.viewport(), QEvent(QEvent.Type.Leave))
                    elif transition == 'hide':
                        self.messages.hide()
                    else:
                        self.messages.setHtml('Replacement transcript')
                    self.assertFalse(timer.isActive())
                    if transition == 'timestamp':
                        self.assertEqual(show.call_args.args[1], '2026-01-02 00:00:00')
                        hide.assert_not_called()
                    else:
                        hide.assert_called_once_with()
                        show.assert_not_called()

    def test_sent_message_menu_emits_exact_edit_id_and_disables_unidentified_edits(self) -> None:
        """Expose sent actions and emit an edit request only with a message identity."""
        requested: list[bytes] = []
        self.messages.edit_requested.connect(requested.append)
        for message_id in (b'EDIT0001', b''):
            with self.subTest(message_id=message_id):
                menu = self.show_message_menu(message_id=message_id)
                self.assertEqual([action.text() for action in menu.actions()], ['Forward', 'Edit', 'Delete Message'])
                edit_action = menu.actions()[1]
                self.assertEqual(edit_action.isEnabled(), bool(message_id))
                edit_action.trigger()
                self.assertEqual(requested, [b'EDIT0001'])
                menu.close()

    def test_forward_action_emits_exact_body_and_original_deadline(self) -> None:
        """Forward the message's plain text independently of its rendered label or edit ID."""
        requested: list[tuple[str, int]] = []
        self.messages.forward_requested.connect(lambda source, delete_at: requested.append((source, delete_at)))
        text = '  First line\n<tag> & "quotes" %20 🧅  '
        with patch('src.gui.common.rounded_bubble_text_edit.time.time', return_value=100):
            for message_id, body, deadline in ((b'EDIT0001', text, 165), (b'', text, 0), (b'', '', 0)):
                with self.subTest(message_id=message_id, body=body, deadline=deadline):
                    requested.clear()
                    menu = self.show_message_menu(message_id=message_id, forward_text=body, delete_at=deadline)
                    forward = next(action for action in menu.actions() if action.text() == 'Forward')
                    self.assertTrue(forward.isEnabled())
                    forward.trigger()
                    self.assertEqual(requested, [(body, deadline)])
                    menu.close()

    def test_forward_menu_uses_the_pointed_bubbles_body_and_deadline(self) -> None:
        """Keep a neighboring message's forwarding metadata out of the selected menu."""
        markup = ''.join(message_bubble_html(
            content_html=label, timestamp_html='14:02:31', outgoing=True,
            background='#0e8071', text_color='#eeeeee', delete_at=deadline,
            sent_actions=True, forward_text=body)
                         for label, body, deadline in (('First bubble', 'First source', 150),
                                                       ('Second bubble', 'Second\nsource 🧅', 200)))
        self.show_transcript(markup)
        requested: list[tuple[str, int]] = []
        self.messages.forward_requested.connect(lambda text, deadline: requested.append((text, deadline)))
        for label, expected in (('First bubble', ('First source', 150)),
                                ('Second bubble', ('Second\nsource 🧅', 200))):
            with self.subTest(label=label):
                point = self.point_to_text(label)
                event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point,
                                          self.messages.viewport().mapToGlobal(point))
                with patch('src.gui.common.rounded_bubble_text_edit.time.time', return_value=100):
                    self.messages.contextMenuEvent(event)
                menu = self.messages._message_context_menu
                assert menu is not None
                next(action for action in menu.actions() if action.text() == 'Forward').trigger()
                self.assertEqual(requested[-1], expected)
                menu.close()
        self.assertEqual(len(requested), 2)

    def test_missing_forward_metadata_disables_forward_action(self) -> None:
        """Prevent forwarding when the message body metadata is missing."""
        requested: list[tuple[str, int]] = []
        self.messages.forward_requested.connect(lambda text, deadline: requested.append((text, deadline)))
        menu = self.show_message_menu()
        forward = next(action for action in menu.actions() if action.text() == 'Forward')
        self.assertFalse(forward.isEnabled())
        forward.trigger()
        self.assertEqual(requested, [])
        menu.close()

    # noinspection PyProtectedMember
    def test_received_timed_message_menu_has_only_a_live_countdown(self) -> None:
        """Keep received messages free of sent actions and stop countdowns on close."""
        with patch('src.gui.common.rounded_bubble_text_edit.time.time', return_value=100) as clock:
            menu    = self.show_message_menu(delete_at=165, sent_actions=False)
            actions = menu.actions()
            self.assertEqual([action.text() for action in actions], ['⏲ 01:05'])
            self.assertFalse(actions[0].isEnabled())
            timer = menu.findChild(QTimer)
            assert timer is not None
            self.assertTrue(timer.isActive())
            self.assertEqual(timer.interval(), 250)

            clock.return_value = 101
            timer.timeout.emit()
            self.assertEqual(actions[0].text(), '⏲ 01:04')
            menu.close()
            self.assertFalse(timer.isActive())
            self.assertIsNone(self.messages._message_context_menu)

    # noinspection PyProtectedMember
    def test_expired_message_does_not_open_actions(self) -> None:
        """Consume a context-menu request at expiry without exposing stale actions."""
        self.show_transcript(message_bubble_html(
            content_html='Expired message', timestamp_html='14:02:31', outgoing=True,
            background='#0e8071', text_color='#eeeeee', delete_at=100, sent_actions=True,
            message_id=b'EDIT0001'))
        point = self.point_to_text('Expired message')
        for now in (100, 101):
            with self.subTest(now=now):
                event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point,
                                          self.messages.viewport().mapToGlobal(point))
                event.ignore()
                with patch('src.gui.common.rounded_bubble_text_edit.time.time', return_value=now):
                    self.messages.contextMenuEvent(event)
                self.assertTrue(event.isAccepted())
                self.assertIsNone(self.messages._message_context_menu)

    # noinspection PyProtectedMember
    def test_ordinary_content_keeps_the_standard_text_context_menu(self) -> None:
        """Delegate content without message metadata to Qt's text menu."""
        for markup in ('<p>Plain target</p>', self.bubble('Plain target')):
            with self.subTest(markup=markup):
                self.show_transcript(markup)
                point = self.point_to_text('Plain target')
                event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, point,
                                          self.messages.viewport().mapToGlobal(point))
                with patch.object(QTextEdit, 'contextMenuEvent') as standard_menu:
                    self.messages.contextMenuEvent(event)
                standard_menu.assert_called_once_with(event)
                self.assertIsNone(self.messages._message_context_menu)

    # noinspection PyProtectedMember
    def test_invalid_menu_anchors_are_rejected_instead_of_exposing_actions(self) -> None:
        """Ignore incomplete metadata, invalid flags, deadlines, and message IDs."""
        for anchor in ('tfc-message-menu:100:1',
                       'tfc-message-menu:100:2:00ff',
                       'tfc-message-menu:bad:1:00ff',
                       'tfc-message-menu:100:1:badhex',
                       'other-menu:100:1:00ff'):
            with self.subTest(anchor=anchor):
                self.show_transcript(self.bubble(f'<a name="{anchor}"></a>Menu target'))
                self.assertIsNone(self.messages._message_menu_options_at(self.point_to_text('Menu target')))
        self.assertIsNone(self.messages._message_menu_options_at(QPoint(-100, -100)))

    # noinspection PyProtectedMember
    def test_countdown_formats_minutes_hours_and_days_and_closes_at_zero(self) -> None:
        """Show readable remaining time across units and close an expired popup."""
        for remaining, expected in ((5, '⏲ 00:05'), (65, '⏲ 01:05'), (3665, '⏲ 01:01:05'),
                                    (90065, '⏲ 1d 01:01:05'), (0, '⏲ 00:00'), (-1, '⏲ 00:00')):
            with self.subTest(remaining=remaining):
                menu   = QMenu(self.owner)
                action = QAction(menu)
                menu.addAction(action)
                menu.show()
                with patch('src.gui.common.rounded_bubble_text_edit.time.time', return_value=100):
                    RoundedBubbleTextEdit._update_message_countdown(menu, action, 100 + remaining)
                self.assertEqual(action.text(), expected)
                self.assertEqual(menu.isVisible(), remaining > 0)
                menu.close()

    # noinspection PyProtectedMember
    def test_message_menu_closes_and_releases_timer_when_deadline_is_reached(self) -> None:
        """Remove sent actions as soon as the original message expires."""
        with patch('src.gui.common.rounded_bubble_text_edit.time.time', return_value=100) as clock:
            menu = self.show_message_menu(delete_at=101)
            self.assertEqual([action.text() for action in menu.actions()], ['Forward', 'Edit', 'Delete Message', '⏲ 00:01'])
            timer = menu.findChild(QTimer)
            assert timer is not None
            clock.return_value = 101
            timer.timeout.emit()
            self.assertFalse(menu.isVisible())
            self.assertFalse(timer.isActive())
            self.assertIsNone(self.messages._message_context_menu)

    # noinspection PyProtectedMember
    def test_changed_document_and_hidden_viewport_dismiss_message_actions(self) -> None:
        """Close actions when their transcript contents or viewport disappear."""
        for change in ('document', 'hide'):
            with self.subTest(change=change):
                menu = self.show_message_menu()
                if change == 'document':
                    self.messages.setPlainText('Replacement transcript')
                else:
                    QApplication.sendEvent(self.messages.viewport(), QEvent(QEvent.Type.Hide))
                self.assertFalse(menu.isVisible())
                self.assertIsNone(self.messages._message_context_menu)

    # noinspection PyProtectedMember
    def test_clearing_an_old_menu_does_not_release_the_current_menu(self) -> None:
        """Ignore a stale popup cleanup callback while disposing of its old menu."""
        current = self.show_message_menu()
        old     = QMenu(self.messages)
        self.messages._clear_message_context_menu(old)
        self.assertIs(self.messages._message_context_menu, current)
        self.assertTrue(current.isVisible())
        current.close()

    def test_revision_link_opens_history_only_for_left_click(self) -> None:
        """Emit the exact revision target and preserve ordinary mouse releases."""
        link = message_revisions_link(b'EDIT0001', datetime(2026, 7, 16, 14, 2, 31), 'Alice', False)
        self.show_transcript(self.bubble(f'<a href="{link}">Edited</a> ordinary text'))
        requested: list[str] = []
        self.messages.revisions_requested.connect(requested.append)

        for label, button in (('Edited', Qt.MouseButton.LeftButton),
                              ('Edited', Qt.MouseButton.RightButton),
                              ('ordinary text', Qt.MouseButton.LeftButton)):
            with self.subTest(label=label, button=button):
                point = self.point_to_text(label)
                event = QMouseEvent(QEvent.Type.MouseButtonRelease, QPointF(point),
                                    QPointF(self.messages.viewport().mapToGlobal(point)),
                                    button, Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier)
                with patch.object(QTextEdit, 'mouseReleaseEvent') as standard_release:
                    self.messages.mouseReleaseEvent(event)
                if label == 'Edited' and button == Qt.MouseButton.LeftButton:
                    self.assertTrue(event.isAccepted())
                    standard_release.assert_not_called()
                else:
                    standard_release.assert_called_once_with(event)
                self.assertEqual(requested, [link])

    def test_revision_link_hover_shows_pointing_cursor(self) -> None:
        """Indicate that the Edited link opens revision history."""
        self.show_transcript(self.bubble('<a href="tfc-message-revisions:target">Edited</a>'))
        self.move_pointer(self.point_to_text('Edited'))
        self.assertEqual(self.messages.viewport().cursor().shape(), Qt.CursorShape.PointingHandCursor)


if __name__ == '__main__':
    unittest.main()
