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

import time

from collections.abc import Iterator
from functools import partial
from typing import cast, Optional as O, TypeAlias
from urllib.parse import unquote

from PySide6.QtCore import QEasingCurve, QEvent, QPoint, QRectF, QRegularExpression, Qt, QTextBoundaryFinder, QTimer, QVariantAnimation, Signal
from PySide6.QtGui import (QAbstractTextDocumentLayout, QAction, QColor, QContextMenuEvent, QCursor, QFontDatabase,
                           QImage, QMouseEvent, QPainter, QPainterPath, QPaintEvent, QPen, QTextBlock, QTextCharFormat,
                           QTextCursor, QTextFormat, QTextFrame, QTextFrameFormat, QTextOption,)
from PySide6.QtWidgets import QMenu, QTextEdit, QToolTip, QWidget, QWidgetAction

from src.gui.common.message_bubbles import (
    CHAT_BUBBLE_HORIZONTAL_PADDING,
    CHAT_BUBBLE_RADIUS,
    CHAT_BUBBLE_VERTICAL_PADDING,
    MESSAGE_MENU_ANCHOR_PREFIX,
    MESSAGE_FORWARD_ANCHOR_PREFIX,
    MESSAGE_REVISIONS_LINK_PREFIX,
    MESSAGE_EXPIRY_LINK_PREFIX,
    timestamp_tooltip_text,
    WHISPER_BUBBLE_BORDER_WIDTH,
    WHISPER_BUBBLE_DASH_GAP,
    WHISPER_BUBBLE_DASH_LENGTH,
)

from src.gui.common.theme.colors import BG_INPUT_FIELD, TEXT_DROP_MENU
from src.gui.common.widgets.buttons import ButtonStyle, MenuActionButton


BubblePaintTarget: TypeAlias = tuple[QRectF, O[QColor]]

EMOJI_GRAPHEMES = QRegularExpression(r'\X')
# Include Emoji 17 additions absent from Qt's Unicode property tables.
EMOJI_PRESENTATION = QRegularExpression(
    r'\p{Emoji_Presentation}|\p{Emoji}\x{FE0F}|[0-9#*]\x{20E3}'
    r'|[\x{1F6D8}\x{1FA8A}\x{1FA8E}\x{1FAC8}\x{1FACD}\x{1FAEA}\x{1FAEF}]'
)
EMOJI_SIZE_SCALE = 1.2


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

class RoundedBubbleTextEdit(QTextEdit):
    """Transcript with rounded bubbles, timestamp tooltips and message menus."""

    edit_requested      = Signal(bytes)
    delete_requested    = Signal(bytes)
    forward_requested   = Signal(str, int)
    revisions_requested = Signal(str)

    def __init__(self, parent: O[QWidget] = None) -> None:
        """Create a message transcript."""
        super().__init__(parent)
        self._timestamp_tooltip_visible = False

        self._expiry_tooltip_timer = QTimer(self)
        self._expiry_tooltip_timer.setInterval(250)
        self._expiry_tooltip_timer.timeout.connect(self._refresh_expiry_tooltip)
        self.document().contentsChanged.connect(self._hide_timestamp_tooltip)

        self._emoji_contrast = 1.0

        self._message_context_menu: O[QMenu] = None
        self.document().contentsChanged.connect(self._close_message_context_menu)

        self._message_highlight_frame    : O[QTextFrame] = None
        self._message_highlight_strength : float         = 0.0

        self._message_highlight_animation = QVariantAnimation(self)
        self._message_highlight_animation.setDuration(1000)
        self._message_highlight_animation.setStartValue(0.0)
        self._message_highlight_animation.setKeyValueAt(0.33, 0.35)
        self._message_highlight_animation.setKeyValueAt(0.66, -0.22)
        self._message_highlight_animation.setEndValue(0.0)
        self._message_highlight_animation.setEasingCurve(QEasingCurve.Type.InOutSine)
        self._message_highlight_animation.valueChanged.connect(self._update_message_highlight)
        self._message_highlight_animation.finished.connect(self._clear_message_highlight)
        self.document().contentsChanged.connect(self._clear_message_highlight)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Transcript Text                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def setHtml(self, text: str) -> None:
        """Load transcript HTML with intact anchors and larger bubble emojis."""
        self.ensurePolished()
        super().setHtml(text)
        self._keep_anchor_graphemes()
        self._enlarge_bubble_emojis()
        self.document().clearUndoRedoStacks()

    def _keep_anchor_graphemes(self) -> None:
        """Extend an anchor's character format through its complete grapheme."""
        document = self.document()

        anchors: list[tuple[int, int, QTextCharFormat]] = []
        block = document.begin()
        while block.isValid():
            fragments: QTextBlock.iterator = block.begin()
            while not fragments.atEnd():
                fragment    = fragments.fragment()
                char_format = fragment.charFormat()
                if char_format.anchorNames():
                    # Qt assigns named HTML anchors to only the first code point.
                    # A format boundary inside a flag or ZWJ sequence breaks shaping.
                    boundary = QTextBoundaryFinder(QTextBoundaryFinder.BoundaryType.Grapheme, block.text())
                    boundary.setPosition(fragment.position() + fragment.length() - block.position())
                    if not boundary.isAtBoundary():
                        end = block.position() + boundary.toNextBoundary()
                        anchors.append((fragment.position(), end, char_format))
                fragments += 1
            block = block.next()

        # Finish reading fragments before changing the document's formatting.
        cursor = QTextCursor(document)
        for start, end, anchor_format in anchors:
            cursor.setPosition(start)
            cursor.setPosition(end, QTextCursor.MoveMode.KeepAnchor)
            cursor.setCharFormat(anchor_format)

    def _bubble_emoji_cursors(self, *, visible_only: bool = False) -> Iterator[tuple[QTextCursor, QColor]]:
        """Yield full emoji graphemes and their bubble's background color."""
        document = self.document()
        layout   = document.documentLayout()

        for frame in self._descendant_frames(document.rootFrame()):
            if not self._is_bubble_frame(frame):
                continue
            if visible_only:
                rect = self._bubble_viewport_rect(layout, frame,
                                                  self.horizontalScrollBar().value(),
                                                  self.verticalScrollBar().value())
                if not rect.intersects(QRectF(self.viewport().rect())):
                    continue

            background = frame.frameFormat().background().color()
            block      = document.findBlock(frame.firstPosition())
            while block.isValid() and block.position() <= frame.lastPosition():
                graphemes = EMOJI_GRAPHEMES.globalMatch(block.text())
                while graphemes.hasNext():
                    match = graphemes.next()
                    emoji = match.captured()
                    if '\ufe0e' in emoji or not EMOJI_PRESENTATION.match(emoji).hasMatch():
                        continue
                    cursor = QTextCursor(document)
                    cursor.setPosition(block.position() + match.capturedStart())
                    cursor.setPosition(block.position() + match.capturedEnd(), QTextCursor.MoveMode.KeepAnchor)
                    yield cursor, background
                block = block.next()

    def _enlarge_bubble_emojis(self) -> None:
        """Increase emoji font sizes by twenty percent without changing other text."""
        use_monochrome = self._needs_monochrome_emojis()
        if use_monochrome:
            # Qt's emoji parser otherwise overrides an explicit monochrome font with the broken color font.
            option = self.document().defaultTextOption()
            option.setFlags(option.flags() | QTextOption.Flag.DisableEmojiParsing)
            self.document().setDefaultTextOption(option)

        for cursor, _background in self._bubble_emoji_cursors():
            font = cursor.charFormat().font().resolve(self.document().defaultFont())

            char_format = QTextCharFormat()
            if font.pixelSize() > 0:
                char_format.setProperty(QTextFormat.Property.FontPixelSize, round(font.pixelSize() * EMOJI_SIZE_SCALE))
            else:
                char_format.setFontPointSize(font.pointSizeF() * EMOJI_SIZE_SCALE)
            if use_monochrome:
                char_format.setFontFamilies(['Noto Emoji'])
            cursor.mergeCharFormat(char_format)

    def _needs_monochrome_emojis(self) -> bool:
        """Detect blank system emoji rendering when an installed monochrome font can replace it."""
        if not QFontDatabase.hasFamily('Noto Emoji'):
            return False

        # Some Qt wheels cannot paint Fedora's COLRv1 font, despite reporting valid glyph metrics.
        probe = QImage(96, 64, QImage.Format.Format_ARGB32)
        probe.fill(Qt.GlobalColor.transparent)
        font = self.document().defaultFont()
        font.setPixelSize(24)

        painter = QPainter(probe)
        painter.setFont(font)
        painter.drawText(probe.rect(), Qt.AlignmentFlag.AlignCenter, '😀 👍🏽')
        painter.end()
        return not any(probe.constBits())

    def set_emoji_contrast(self, contrast: int) -> None:
        """Apply message contrast to color emojis by blending with their bubble."""
        self._emoji_contrast = max(0, min(100, contrast)) / 100
        self.viewport().update()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def highlight_message(self, anchor: str) -> None:
        """Jump to an anchored message and pulse its bubble shade for one second."""
        self._clear_message_highlight()
        self.scrollToAnchor(anchor)

        # Resolve the exact anchored row, including messages with identical bodies.
        document = self.document()
        block    = document.begin()
        while block.isValid():
            fragments: QTextBlock.iterator = block.begin()
            while not fragments.atEnd():
                fragment = fragments.fragment()
                if anchor in fragment.charFormat().anchorNames():
                    position = fragment.position()
                    for frame in self._descendant_frames(document.rootFrame()):
                        if self._is_bubble_frame(frame) and frame.firstPosition() <= position <= frame.lastPosition():
                            self._message_highlight_frame = frame
                            self._message_highlight_animation.start()
                            return
                    return
                fragments += 1
            block = block.next()

    def _update_message_highlight(self, strength: float) -> None:
        """Repaint the pulse without changing message text or transcript layout."""
        self._message_highlight_strength = strength
        self.viewport().update()

    def _clear_message_highlight(self) -> None:
        """Restore normal shading when the pulse ends or the transcript changes."""
        self._message_highlight_animation.stop()
        self._message_highlight_frame    = None
        self._message_highlight_strength = 0.0
        self.viewport().update()

    def viewportEvent(self, event: QEvent) -> bool:
        """Update timestamp tooltips and dismiss message menus when hidden."""
        event_type = event.type()

        if event_type == QEvent.Type.MouseMove:
            self._update_timestamp_tooltip(cast(QMouseEvent, event))
        elif event_type == QEvent.Type.Leave:
            self._hide_timestamp_tooltip()
        elif event_type == QEvent.Type.Hide:
            self._hide_timestamp_tooltip()
            self._close_message_context_menu()
            self._clear_message_highlight()

        return super().viewportEvent(event)

    def contextMenuEvent(self, event: QContextMenuEvent) -> None:
        """Show message actions and a readable live countdown in their own menu."""
        self._close_message_context_menu()
        options = self._message_menu_options_at(event.pos())
        if options is None:
            super().contextMenuEvent(event)
            return

        delete_at, sent_actions, message_id = options
        if delete_at and delete_at <= int(time.time()):
            event.accept()
            return

        menu = QMenu(self)
        # The countdown is informational, but must remain as readable as the actions.
        menu.setStyleSheet(f'QMenu::item:disabled {{ color: {TEXT_DROP_MENU}; }}')
        self._message_context_menu = menu

        if sent_actions:
            forward_action = menu.addAction('Forward')
            forward_anchor = next((anchor for anchor in self._bubble_anchor_names_at(event.pos())
                                   if anchor.startswith(MESSAGE_FORWARD_ANCHOR_PREFIX)), None)
            forward_action.setEnabled(forward_anchor is not None)
            if forward_anchor is not None:
                text = unquote(forward_anchor[len(MESSAGE_FORWARD_ANCHOR_PREFIX):])
                forward_action.triggered.connect(lambda _checked=False: self.forward_requested.emit(text, delete_at))

            edit_action = menu.addAction('Edit')
            edit_action.setEnabled(bool(message_id))
            edit_action.triggered.connect(lambda _checked=False: self.edit_requested.emit(message_id))

            delete_action = QWidgetAction(menu)
            delete_action.setText('Delete Message')
            delete_action.setDefaultWidget(MenuActionButton('Delete Message', delete_action.trigger,
                                                            style=ButtonStyle.DESTRUCTIVE, parent=menu))
            delete_action.setEnabled(bool(message_id))
            delete_action.triggered.connect(lambda _checked=False: self.delete_requested.emit(message_id))
            menu.addAction(delete_action)

        if delete_at:
            countdown = QAction(menu)
            countdown.setEnabled(False)
            menu.addAction(countdown)
            timer = QTimer(menu)
            timer.setInterval(250)
            timer.timeout.connect(partial(self._update_message_countdown, menu, countdown, delete_at))
            menu.aboutToHide.connect(timer.stop)
            self._update_message_countdown(menu, countdown, delete_at)
            timer.start()

        menu.aboutToHide.connect(partial(self._clear_message_context_menu, menu))
        menu.popup(event.globalPos())
        event.accept()

    def _message_menu_options_at(self, position: QPoint) -> O[tuple[int, bool, bytes]]:
        """Read trusted menu metadata from the bubble under the pointer."""
        for anchor in self._bubble_anchor_names_at(position):
            if not anchor.startswith(MESSAGE_MENU_ANCHOR_PREFIX):
                continue
            fields = anchor[len(MESSAGE_MENU_ANCHOR_PREFIX):].split(':')
            if len(fields) != 3 or fields[1] not in ('0', '1'):
                return None
            try:
                return int(fields[0]), fields[1] == '1', bytes.fromhex(fields[2])
            except ValueError:
                return None
        return None

    def _bubble_anchor_names_at(self, position: QPoint) -> list[str]:
        """Read action metadata belonging to the bubble under the pointer."""
        document = self.document()
        layout   = document.documentLayout()
        for frame in self._descendant_frames(document.rootFrame()):
            if not self._is_bubble_frame(frame):
                continue
            rect = self._bubble_viewport_rect(layout, frame,
                                              self.horizontalScrollBar().value(),
                                              self.verticalScrollBar().value())
            if not rect.contains(position):
                continue

            anchors: list[str] = []
            block = document.findBlock(frame.firstPosition())
            while block.isValid() and block.position() <= frame.lastPosition():
                fragments: QTextBlock.iterator = block.begin()
                while not fragments.atEnd():
                    anchors.extend(fragments.fragment().charFormat().anchorNames())
                    fragments += 1
                block = block.next()
            return anchors
        return []

    @staticmethod
    def _update_message_countdown(menu      : QMenu,
                                  action    : QAction,
                                  delete_at : int,
                                  ) -> None:
        """Refresh remaining time and dismiss the menu when its message expires."""
        remaining = max(0, delete_at - int(time.time()))

        days, remainder  = divmod(remaining, 86400)
        hours, remainder = divmod(remainder, 3600)
        minutes, seconds = divmod(remainder, 60)

        countdown = (f'{hours:02d}:{minutes:02d}:{seconds:02d}' if days or hours
                     else f'{minutes:02d}:{seconds:02d}')
        if days:
            countdown = f'{days}d {countdown}'
        action.setText(f'⏲ {countdown}')
        if not remaining:
            menu.close()

    def _close_message_context_menu(self) -> None:
        """Dismiss message actions when the transcript changes or is hidden."""
        if self._message_context_menu is not None:
            self._message_context_menu.close()

    def _clear_message_context_menu(self, menu: QMenu) -> None:
        """Release the popup and its countdown timer after it closes."""
        if self._message_context_menu is menu:
            self._message_context_menu = None
        menu.deleteLater()

    def _update_timestamp_tooltip(self, event: QMouseEvent) -> None:
        """Show the pointed-to timestamp or live message expiry countdown."""
        # Read the full timestamp from the link under the pointer.
        timestamp_anchor = self.anchorAt(event.position().toPoint())
        if timestamp_anchor.startswith(MESSAGE_EXPIRY_LINK_PREFIX):
            self._expiry_tooltip_timer.start()
            self._refresh_expiry_tooltip()
            return

        self._expiry_tooltip_timer.stop()
        tooltip_text = timestamp_tooltip_text(timestamp_anchor)

        if not tooltip_text:
            self._hide_timestamp_tooltip()
            return

        QToolTip.showText(event.globalPosition().toPoint(),
                          tooltip_text,
                          self.viewport())

        self._timestamp_tooltip_visible = True

    def _refresh_expiry_tooltip(self) -> None:
        """Refresh the hovered message's countdown from its original deadline."""
        position = QCursor.pos()
        anchor   = self.anchorAt(self.viewport().mapFromGlobal(position))
        if not anchor.startswith(MESSAGE_EXPIRY_LINK_PREFIX):
            self._hide_timestamp_tooltip()
            return
        try:
            delete_at = int(anchor[len(MESSAGE_EXPIRY_LINK_PREFIX):])
        except ValueError:
            self._hide_timestamp_tooltip()
            return

        remaining = delete_at - int(time.time())
        if remaining <= 0:
            self._hide_timestamp_tooltip()
            return

        days, remainder  = divmod(remaining, 86400)
        hours, remainder = divmod(remainder, 3600)
        minutes, seconds = divmod(remainder, 60)

        parts = []
        if days:
            parts.append(f'{days}d')
        if hours:
            parts.append(f'{hours}h')
        if minutes:
            parts.append(f'{minutes}min')
        parts.append(f'{seconds}s')
        QToolTip.showText(position, 'Disappears in ' + ' '.join(parts), self.viewport())
        self._timestamp_tooltip_visible = True

    def _hide_timestamp_tooltip(self) -> None:
        """Hide the active transcript tooltip and stop its countdown."""
        self._expiry_tooltip_timer.stop()
        if self._timestamp_tooltip_visible:
            QToolTip.hideText()
            self._timestamp_tooltip_visible = False

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Open revision history when its muted Edited link is clicked."""
        anchor = self.anchorAt(event.position().toPoint())
        if event.button() == Qt.MouseButton.LeftButton and anchor.startswith(MESSAGE_REVISIONS_LINK_PREFIX):
            self.revisions_requested.emit(anchor)
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Show a pointing cursor over the Edited revision-history link."""
        super().mouseMoveEvent(event)
        if self.anchorAt(event.position().toPoint()).startswith(MESSAGE_REVISIONS_LINK_PREFIX):
            self.viewport().setCursor(Qt.CursorShape.PointingHandCursor)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def paintEvent(self, event: QPaintEvent) -> None:
        """Draw smooth bubble corners and dashed whisper outlines."""
        super().paintEvent(event)

        painter = QPainter(self.viewport())
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)

        for rect, whisper_color in self._bubble_frame_rects():
            radius = min(CHAT_BUBBLE_RADIUS,
                         rect.width()  / 2,
                         rect.height() / 2)

            self._mask_square_corners(painter, rect, radius)

            if whisper_color is not None:
                self._paint_whisper_outline(painter, rect,
                                            radius, whisper_color)

        self._paint_emoji_contrast(painter)

        # Shade only the selected bubble; keep the document and its colors intact.
        frame    = self._message_highlight_frame
        strength = self._message_highlight_strength
        if frame is not None and strength:
            rect = self._bubble_viewport_rect(self.document().documentLayout(), frame,
                                              self.horizontalScrollBar().value(),
                                              self.verticalScrollBar().value())
            radius = min(CHAT_BUBBLE_RADIUS, rect.width() / 2, rect.height() / 2)
            path   = QPainterPath()
            path.addRoundedRect(rect, radius, radius)
            shade = QColor(Qt.GlobalColor.white if strength > 0 else Qt.GlobalColor.black)
            shade.setAlphaF(abs(strength))
            painter.fillPath(path, shade)

    def _paint_emoji_contrast(self, painter: QPainter) -> None:
        """Dim color glyphs against the bubble while preserving text and selection."""
        if self._emoji_contrast >= 1.0:
            return
        selection = self.textCursor()
        for cursor, background in self._bubble_emoji_cursors(visible_only=True):
            if (selection.hasSelection()
                    and selection.selectionStart() < cursor.selectionEnd()
                    and selection.selectionEnd() > cursor.selectionStart()):
                continue

            block = cursor.block()
            start = cursor.selectionStart() - block.position()
            end   = cursor.selectionEnd()   - block.position()
            line  = block.layout().lineForTextPosition(start)

            start_x, _ = cast(tuple[float, int], line.cursorToX(start))
            end_x,   _ = cast(tuple[float, int], line.cursorToX(end))

            cursor.setPosition(cursor.selectionStart())
            rect = QRectF(self.cursorRect(cursor))
            rect.translate(min(0, end_x - start_x), 0)
            rect.setWidth(abs(end_x - start_x))
            background.setAlphaF(1.0 - self._emoji_contrast)
            painter.fillRect(rect, background)

    @staticmethod
    def _mask_square_corners(painter : QPainter,
                             rect    : QRectF,
                             radius  : float,
                             ) -> None:
        """Cover square table corners with the transcript background."""
        square_path = QPainterPath()
        square_path.addRect(rect)

        rounded_path = QPainterPath()
        rounded_path.addRoundedRect(rect, radius, radius)

        corner_mask = square_path.subtracted(rounded_path)
        painter.fillPath(corner_mask, QColor(BG_INPUT_FIELD))

    @staticmethod
    def _paint_whisper_outline(painter       : QPainter,
                               rect          : QRectF,
                               radius        : float,
                               whisper_color : QColor,
                               ) -> None:
        """Draw the dashed outline inside a whisper-message bubble."""
        border_inset = WHISPER_BUBBLE_BORDER_WIDTH / 2
        outline_rect = rect.adjusted( border_inset,  border_inset,
                                     -border_inset, -border_inset)

        outline_radius = max(0.0, radius - border_inset)
        pen            = QPen(whisper_color, WHISPER_BUBBLE_BORDER_WIDTH)

        # Qt measures custom dash lengths in units of the current pen width.
        dash_length = WHISPER_BUBBLE_DASH_LENGTH / WHISPER_BUBBLE_BORDER_WIDTH
        dash_gap    = WHISPER_BUBBLE_DASH_GAP / WHISPER_BUBBLE_BORDER_WIDTH

        pen.setDashPattern([dash_length, dash_gap])
        pen.setCapStyle(Qt.PenCapStyle.FlatCap)

        painter.save()
        painter.setPen(pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(outline_rect, outline_radius, outline_radius)
        painter.restore()

    def _bubble_frame_rects(self) -> list[BubblePaintTarget]:
        """Return visible bubbles and optional whisper outline colors."""
        # Collect the document and viewport geometry used to locate bubbles.
        document = self.document()
        layout   = document.documentLayout()

        horizontal_offset = self.horizontalScrollBar().value()
        vertical_offset   = self.verticalScrollBar().value()
        viewport_rect     = QRectF(self.viewport().rect())

        # Collect the outer bubble frames visible in the transcript.
        bubble_frames: list[BubblePaintTarget] = []

        for frame in self._descendant_frames(document.rootFrame()):
            if not self._is_bubble_frame(frame):
                continue

            rect = self._bubble_viewport_rect(layout, frame,
                                              horizontal_offset,
                                              vertical_offset)
            if not rect.intersects(viewport_rect):
                continue

            frame_format  = frame.frameFormat()
            whisper_color = self._whisper_border_color(frame_format)

            bubble_frames.append((rect, whisper_color))

        return bubble_frames

    @classmethod
    def _is_bubble_frame(cls, frame: QTextFrame) -> bool:
        """Check whether a filled frame is a bubble, not nested content."""
        background_style = frame.frameFormat().background().style()
        frame_is_filled  = background_style != Qt.BrushStyle.NoBrush

        return frame_is_filled and not cls._has_solid_ancestor(frame)

    @staticmethod
    def _bubble_viewport_rect(layout            : QAbstractTextDocumentLayout,
                              frame             : QTextFrame,
                              horizontal_offset : int,
                              vertical_offset   : int,
                              ) -> QRectF:
        """Map a bubble frame onto the visible transcript viewport."""
        rect = QRectF(layout.frameBoundingRect(frame))

        # Qt places the table frame inside its cell padding even though the
        # reported size already covers the background. Move only its origin.
        rect.translate(-CHAT_BUBBLE_HORIZONTAL_PADDING,
                       -CHAT_BUBBLE_VERTICAL_PADDING)

        # Apply the transcript's current scroll position.
        rect.translate(-horizontal_offset, -vertical_offset)
        return rect

    @staticmethod
    def _whisper_border_color(frame_format: QTextFrameFormat) -> O[QColor]:
        """Return the whisper color stored in a dashed frame border."""
        dashed_border = QTextFrameFormat.BorderStyle.BorderStyle_Dashed

        if frame_format.borderStyle() != dashed_border:
            return None

        return frame_format.borderBrush().color()

    @staticmethod
    def _has_solid_ancestor(frame: QTextFrame) -> bool:
        """Check whether a frame is nested inside another filled frame."""
        # Qt returns None at the root despite the non-optional parentFrame stub.
        parent = cast(O[QTextFrame], frame.parentFrame())

        while parent is not None:
            background_style = parent.frameFormat().background().style()
            if background_style != Qt.BrushStyle.NoBrush:
                return True

            # noinspection PyUnresolvedReferences
            parent = cast(O[QTextFrame], parent.parentFrame())

        return False

    @classmethod
    def _descendant_frames(cls, frame: QTextFrame) -> Iterator[QTextFrame]:
        """Yield all nested document frames in paint order."""
        for child in frame.childFrames():
            yield child
            yield from cls._descendant_frames(child)
