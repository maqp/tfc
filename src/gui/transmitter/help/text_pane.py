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

import re

from pathlib import Path
from typing import cast, Optional as O

from PySide6.QtCore import QPoint, QPointF, QRect, QRectF, QRegularExpression, QSizeF, Qt, QUrl, Signal
from PySide6.QtGui import (
    QColor,
    QDesktopServices,
    QFont,
    QImage,
    QMouseEvent,
    QPaintEvent,
    QPainter,
    QPixmap,
    QPyTextObject,
    QResizeEvent,
    QTextBlock,
    QTextBlockFormat,
    QTextCharFormat,
    QTextCursor,
    QTextDocument,
    QTextFormat,
    QTextLength,
    QTextList,
    QTextObjectInterface,
)
from PySide6.QtWidgets import QApplication, QTextBrowser

from src.gui.common.theme.colors import HELP_CAUTION, HELP_IMPORTANT, HELP_NOTE, HELP_TIP, HELP_WARNING
from src.gui.transmitter.common import set_markdown_help
from src.gui.transmitter.help.help_files import HelpFiles, WIKI_SLIDER_IMAGES
from src.gui.transmitter.help.image_viewer import HelpImageViewer


_ALERT_COLORS = {'Note': HELP_NOTE,
                 'Tip': HELP_TIP,
                 'Important': HELP_IMPORTANT,
                 'Warning': HELP_WARNING,
                 'Caution': HELP_CAUTION}
_ALERT_COLOR     = QTextFormat.Property.UserProperty
_WIKI_STYLESHEET = Path(__file__).with_name('help.css')

_INLINE_CONTROL_IMAGES = ('tfc-help-button:', f'{WIKI_SLIDER_IMAGES}/')

_ALERT_LINE = re.compile(r'^(?P<quote> {0,3}>[ \t]*)\[(?P<label>!(?:note|tip|important|warning|caution)])(?=[ \t]*$)',
                         re.IGNORECASE | re.MULTILINE)

_CENTER_LINE = re.compile(r'^(?P<indent> {0,3})<center>(?P<body>[^\n]+)</center>(?=[ \t]*$)', re.MULTILINE)


class _SmoothHelpImages(QPyTextObject):
    """Draw help images with smooth scaling and Qt's native image sizing."""

    def __init__(self, document: QTextDocument) -> None:
        """Retain Qt's image handler and register smooth image drawing."""
        super().__init__(document)
        layout  = document.documentLayout()
        handler = cast(O[QTextObjectInterface], layout.handlerForObject(QTextFormat.ObjectTypes.ImageObject))
        assert handler is not None
        self._image_handler: QTextObjectInterface = handler
        layout.registerHandler(QTextFormat.ObjectTypes.ImageObject, self)

    def intrinsicSize(self,
                      document     : QTextDocument,
                      position     : int,
                      image_format : QTextFormat,
                      ) -> QSizeF:
        """Keep Qt's aspect ratio, explicit dimensions, and responsive width limits."""
        return self._image_handler.intrinsicSize(document, position, image_format)

    def drawObject(self,
                   painter      : QPainter,
                   rect         : QRectF | QRect,
                   document     : QTextDocument,
                   position     : int,
                   image_format : QTextFormat,
                   ) -> None:
        """Resample raster images at the display's pixel density before drawing."""
        if isinstance(rect, QRect):
            rect = QRectF(rect)

        painter.save()
        try:
            painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
            resource = document.resource(QTextDocument.ResourceType.ImageResource,
                                         QUrl(image_format.toImageFormat().name()))
            if isinstance(resource, QPixmap):
                resource = resource.toImage()
            if isinstance(resource, QImage):
                target_size = painter.deviceTransform().mapRect(rect).size().toSize()

                image = resource.scaled(target_size,
                                        Qt.AspectRatioMode.IgnoreAspectRatio,
                                        Qt.TransformationMode.SmoothTransformation)
                painter.drawImage(rect, image)
            else:
                self._image_handler.drawObject(painter, rect, document, position, image_format)
        finally:
            painter.restore()


class TextPane(QTextBrowser):
    """Rendered help document body."""

    internal_page_requested = Signal(str)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, help_files: type[HelpFiles] = HelpFiles) -> None:
        """Create the transmitter help text pane."""
        super().__init__()
        self._help_files      : type[HelpFiles] = help_files
        self._heading_anchors : set[str]        = set()
        self._showing_wiki    : bool            = False
        self._image_press     : O[QPointF]      = None

        self._smooth_images: _SmoothHelpImages = _SmoothHelpImages(self.document())

        # Keep navigation inside the help overlay until a link is classified.
        self.setObjectName('transmitterHelpText')
        self.setReadOnly(True)
        self.setOpenLinks(False)
        self.setOpenExternalLinks(False)
        self.anchorClicked.connect(self._open_help_link)
        interaction_flags = Qt.TextInteractionFlag(
            Qt.TextInteractionFlag.TextSelectableByMouse.value
            | Qt.TextInteractionFlag.LinksAccessibleByMouse.value)
        self.setTextInteractionFlags(interaction_flags)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def open_page(self,
                  relative_path   : str,
                  *,
                  preserve_scroll : bool = False,
                  ) -> str:
        """Render an article and jump to its heading fragment when one is supplied."""
        url  = QUrl(relative_path)
        page = self._help_files.relative_page_path(url.path())
        try:
            path = self._help_files.resolve_path(page)
        except ValueError:
            page = self._help_files.general_page
            path = self._help_files.resolve_path(page)

        wiki_path = self._help_files.wiki_path(page)
        if wiki_path is not None:
            page = self._help_files.wiki_page_id(wiki_path)

        # Capture the current viewport only when reloading the visible article.
        scroll_bar      = self.verticalScrollBar()
        scroll_position = scroll_bar.value() if preserve_scroll else 0

        self._image_press  = None
        self._showing_wiki = wiki_path is not None
        if wiki_path is not None:
            self.document().setBaseUrl(QUrl.fromLocalFile(str(wiki_path.parent) + '/'))
            self.document().setDocumentMargin(16)
            try:
                self.document().setDefaultStyleSheet(_WIKI_STYLESHEET.read_text(encoding='utf-8'))
                self.setHtml(wiki_path.read_text(encoding='utf-8'))
            except (OSError, UnicodeError):
                self.setPlainText('The installed help page could not be loaded.')
            else:
                self._trim_list_item_breaks()
        else:
            self.document().setBaseUrl(QUrl.fromLocalFile(str(path.parent) + '/'))
            self._render_article(self._help_files.read_page(page))
            self._apply_heading_anchors()

        self._apply_image_layout()
        # Refresh the layout before restoring the scroll position or jumping to a heading.
        document = self.document()
        document.markContentsDirty(0, document.characterCount())
        scroll_bar.setValue(scroll_position)
        if url.hasFragment() and (self._showing_wiki or url.fragment() in self._heading_anchors):
            self.scrollToAnchor(url.fragment())

        return page

    def _trim_list_item_breaks(self) -> None:
        """Remove a terminal HTML line break already supplied by the list item boundary."""
        block = self.document().begin()
        while block.isValid():
            text_list = cast(O[QTextList], block.textList())
            if text_list is not None and block.text().endswith('\u2028'):
                cursor = QTextCursor(block)
                cursor.movePosition(QTextCursor.MoveOperation.EndOfBlock)
                cursor.deletePreviousChar()
            block = block.next()

    def _render_article(self, markdown: str) -> None:
        """Preserve help block markers through Qt's Markdown parser."""
        marker = '\ue000'
        while marker in markdown:
            marker += '\ue000'

        alert_tag    = f'{marker}!'
        alert_source = f'{alert_tag}&#91;'
        center_tag   = f'{marker}< '
        center_end   = f' >{marker}'

        # Mark whole source lines. Encode the opening bracket so it cannot become a reference link.
        markdown, alerts  = _ALERT_LINE.subn(rf'\g<quote>{alert_source}\g<label>', markdown)
        markdown, centers = _CENTER_LINE.subn(rf'\g<indent>{center_tag}\g<body>{center_end}', markdown)
        set_markdown_help(self, markdown)
        if not (alerts or centers):
            return

        document = self.document()
        block    = document.begin()

        alert_color : O[str] = None
        in_quote    : bool   = False
        while block.isValid():
            layout = block.blockFormat()
            line   = block.text()
            quote  = layout.intProperty(QTextFormat.Property.BlockQuoteLevel)
            if quote == 0:
                alert_color = None
            elif not in_quote and quote == 1 and line.startswith(alert_tag):
                alert_color = self._label_alert(QTextCursor(block), line.removeprefix(alert_tag), len(alert_tag))
            in_quote = quote > 0

            if alert_color is not None:
                cursor = QTextCursor(block)
                layout.setProperty(_ALERT_COLOR, alert_color)
                layout.setLeftMargin(max(16, layout.leftMargin() - 24))
                layout.setRightMargin(0)
                cursor.setBlockFormat(layout)

            if line.startswith(center_tag) and line.endswith(center_end):
                self._center_paragraph(block, center_tag, center_end)
            block = block.next()

        # Remove temporary markers and restore tags that parsed as literal text.
        for tag, original in ((alert_source, '['), (alert_tag, ''), (center_tag, '<center>'), (center_end, '</center>')):
            cursor = document.find(tag)
            while not cursor.isNull():
                cursor.insertText(original)
                cursor = document.find(tag, cursor)

    @staticmethod
    def _label_alert(cursor : QTextCursor,
                     text   : str,
                     prefix : int,
                     ) -> O[str]:
        """Replace a parsed alert marker with a colored title above its body."""
        marker, end, body = text.partition(']')
        title             = marker.removeprefix('[!').capitalize()
        color             = _ALERT_COLORS.get(title)
        if not end or color is None or not marker.startswith('[!'):
            return None

        # Qt may join the heading line and the first body line into one paragraph.
        length = prefix + len(marker) + 1
        if body.startswith(' '):
            length += 1
        cursor.movePosition(QTextCursor.MoveOperation.NextCharacter, QTextCursor.MoveMode.KeepAnchor, length)

        title_format = QTextCharFormat()
        title_format.setForeground(QColor(color))
        title_format.setFontWeight(QFont.Weight.Bold)
        cursor.insertText(title, title_format)
        if body:
            cursor.insertText('\u2028', QTextCharFormat())

        return color

    @staticmethod
    def _center_paragraph(block     : QTextBlock,
                          open_tag  : str,
                          close_tag : str,
                          ) -> None:
        """Center a tagged paragraph while leaving literal tags in code alone."""
        cursor = QTextCursor(block)
        cursor.movePosition(QTextCursor.MoveOperation.NextCharacter, QTextCursor.MoveMode.KeepAnchor, len(open_tag))
        if 'monospace' in (cursor.charFormat().fontFamilies() or []):
            return

        cursor.removeSelectedText()
        cursor.movePosition(QTextCursor.MoveOperation.EndOfBlock)
        cursor.movePosition(QTextCursor.MoveOperation.PreviousCharacter, QTextCursor.MoveMode.KeepAnchor, len(close_tag))
        cursor.removeSelectedText()

        layout = block.blockFormat()
        layout.setAlignment(Qt.AlignmentFlag.AlignHCenter)
        cursor.setBlockFormat(layout)

    def paintEvent(self, event: QPaintEvent) -> None:
        """Draw a continuous accent rule beside each alert's quoted paragraphs."""
        super().paintEvent(event)

        document = self.document()
        layout   = document.documentLayout()
        scroll   = self.verticalScrollBar().value()
        left     = document.documentMargin() - self.horizontalScrollBar().value()

        painter = QPainter(self.viewport())
        painter.setClipRect(event.rect())
        block = document.begin()
        while block.isValid():
            first      = block
            wiki_alert = first.userState() == 1
            color      = first.blockFormat().stringProperty(_ALERT_COLOR)
            if wiki_alert:
                color = first.begin().fragment().charFormat().foreground().color().name()

            block = block.next()
            if not color:
                continue

            top = layout.blockBoundingRect(first).top() - scroll
            if top > event.rect().bottom():
                break

            last = first
            while block.isValid():
                if wiki_alert:
                    if block.userState() != 2:
                        break
                elif block.blockFormat().stringProperty(_ALERT_COLOR) != color:
                    break

                last  = block
                block = block.next()

            bottom = layout.blockBoundingRect(last).bottom() - scroll
            painter.fillRect(QRectF(left, top, 4, bottom - top), QColor(color))
        painter.end()

    def _apply_heading_anchors(self) -> None:
        """Give rendered headings GitHub-style anchors, including duplicate suffixes."""
        self._heading_anchors.clear()
        document = self.document()
        block    = document.begin()
        while block.isValid():
            # Parsed headings exclude code examples and expose text without Markdown markup.
            if block.blockFormat().headingLevel():
                slug = re.sub(r'[^\w -]', '', block.text().strip().lower()).replace(' ', '-')
                if slug:
                    anchor = slug
                    suffix = 1
                    while anchor in self._heading_anchors:
                        anchor = f'{slug}-{suffix}'
                        suffix += 1
                    self._heading_anchors.add(anchor)

                    anchor_format = QTextCharFormat()
                    anchor_format.setAnchor(True)
                    anchor_format.setAnchorNames([anchor])
                    cursor = QTextCursor(block)
                    cursor.movePosition(QTextCursor.MoveOperation.NextCharacter, QTextCursor.MoveMode.KeepAnchor)
                    cursor.mergeCharFormat(anchor_format)
            block = block.next()

    def _apply_image_layout(self) -> None:
        """Size help illustrations and keep normal paragraph gaps around them.

        Write standalone images as `![Description](image.png){width=320 align=center}`.
        Width and height are optional; one dimension preserves the aspect ratio.
        Images without explicit dimensions shrink to the available article width.
        Match rendered images so code examples retain their literal attribute text.
        """
        attribute_pattern = r'(?:(?:width|height)=[1-9][0-9]*|align=(?:left|center|right))'
        layout_pattern    = QRegularExpression(r'\{' + attribute_pattern
                                               + r'(?:[ \t]+' + attribute_pattern + r')*\}')

        alignments = {'left': Qt.AlignmentFlag.AlignLeft,
                      'center': Qt.AlignmentFlag.AlignHCenter,
                      'right': Qt.AlignmentFlag.AlignRight}

        document = self.document()
        cursor   = document.find(layout_pattern)
        while not cursor.isNull():
            image_cursor = QTextCursor(cursor)
            image_cursor.setPosition(cursor.selectionStart())
            image_cursor.movePosition(QTextCursor.MoveOperation.PreviousCharacter, QTextCursor.MoveMode.KeepAnchor)
            image_format = image_cursor.charFormat()
            if image_format.isImageFormat():
                attribute_text = cursor.selectedText().removeprefix('{').removesuffix('}')
                attributes     = dict(attribute.split('=', 1) for attribute in attribute_text.split())

                image = image_format.toImageFormat()
                if 'width' in attributes:
                    image.setWidth(float(attributes['width']))
                if 'height' in attributes:
                    image.setHeight(float(attributes['height']))
                if cursor.charFormat().isAnchor():
                    image.setAnchor(True)
                    image.setAnchorHref(cursor.charFormat().anchorHref())
                image_cursor.setCharFormat(image)

                if 'align' in attributes:
                    block = image_cursor.blockFormat()
                    block.setAlignment(alignments[attributes['align']])
                    image_cursor.setBlockFormat(block)

                # Remove the authoring attributes while retaining the image and any link.
                cursor.removeSelectedText()
            cursor = document.find(layout_pattern, cursor)

        # Let Qt recalculate image sizes when the viewport changes, without upscaling small images.
        text_block = document.begin()
        while text_block.isValid():
            iterator: QTextBlock.iterator = text_block.begin()
            has_illustration = False
            while not iterator.atEnd():
                fragment = iterator.fragment()
                image    = fragment.charFormat().toImageFormat()
                if image.isValid():
                    has_illustration = has_illustration or not image.name().startswith(_INLINE_CONTROL_IMAGES)
                    if not image.width() and not image.height():
                        image.setMaximumWidth(QTextLength(QTextLength.Type.PercentageLength, 100))
                        image_cursor = QTextCursor(document)
                        image_cursor.setPosition(fragment.position())
                        image_cursor.setPosition(fragment.position() + fragment.length(), QTextCursor.MoveMode.KeepAnchor)
                        image_cursor.setCharFormat(image)
                iterator += 1

            if has_illustration:
                block_format = text_block.blockFormat()
                if block_format.lineHeightType() == QTextBlockFormat.LineHeightTypes.ProportionalHeight.value:
                    # Qt otherwise adds prose leading as a fraction of the image's height.
                    block_format.setLineHeight(0, QTextBlockFormat.LineHeightTypes.SingleHeight.value)
                    QTextCursor(text_block).setBlockFormat(block_format)

            text_block = text_block.next()

    def resizeEvent(self, event: QResizeEvent) -> None:
        """Keep the visible text in place when a layout change rewraps the article."""
        # A heading jump can precede the final viewport width and scrollbar layout.
        cursor     = self.cursorForPosition(QPoint(0, 0))
        cursor_top = self.cursorRect(cursor).top()
        super().resizeEvent(event)

        scroll_bar = self.verticalScrollBar()
        scroll_bar.setValue(scroll_bar.value() + self.cursorRect(cursor).top() - cursor_top)

    def _image_at(self, position: QPointF) -> str:
        """Find an illustration under the pointer while honoring authored links."""
        if self.anchorAt(position.toPoint()):
            return ''

        offset = QPointF(self.horizontalScrollBar().value(), self.verticalScrollBar().value())
        source = self.document().documentLayout().imageAt(position + offset)
        if source.startswith(_INLINE_CONTROL_IMAGES):
            return ''

        return source

    def mousePressEvent(self, event: QMouseEvent) -> None:
        """Record the start of a possible illustration click."""
        if event.button() == Qt.MouseButton.LeftButton:
            self._image_press = event.position() if self._image_at(event.position()) else None
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        """Indicate clickable images and preserve text selection during a drag."""
        if self._image_press is not None:
            distance = (event.position() - self._image_press).manhattanLength()
            if distance >= QApplication.startDragDistance():
                self._image_press = None

        super().mouseMoveEvent(event)
        if not event.buttons() and self._image_at(event.position()):
            self.viewport().setCursor(Qt.CursorShape.PointingHandCursor)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        """Open the selected help illustration at full screen."""
        press = self._image_press
        self._image_press = None
        super().mouseReleaseEvent(event)
        if event.button() != Qt.MouseButton.LeftButton or press is None:
            return

        position = event.position()
        distance = (position - press).manhattanLength()
        if distance >= QApplication.startDragDistance():
            return

        source = self._image_at(position)
        if not source or source != self._image_at(press):
            return

        image = self.document().resource(QTextDocument.ResourceType.ImageResource, QUrl(source))
        if isinstance(image, QPixmap):
            image = image.toImage()
        if isinstance(image, QImage) and not image.isNull():
            HelpImageViewer(self, image).showFullScreen()

    def _open_help_link(self, url: QUrl) -> None:
        """Open internal Markdown links in the help overlay and external links normally."""
        # A fragment alone targets the visible article, not the resource base directory.
        if url.isRelative() and not url.path() and url.hasFragment():
            if self._showing_wiki or url.fragment() in self._heading_anchors:
                self.scrollToAnchor(url.fragment())
            return

        # Resolve attachments and sibling articles relative to the displayed page.
        url = self.document().baseUrl().resolved(url)

        if self._showing_wiki:
            self._open_wiki_link(url)
            return

        # Route local files beneath the help root back through overlay navigation.
        if url.isLocalFile():
            page = self._local_help_page(url)
            if page is not None and self._open_internal_page(page, fragment=url.fragment()):
                return

        # Relative Markdown links use the same validated internal-page route.
        if url.isRelative() and self._open_internal_page(url.path(), fragment=url.fragment()):
            return

        # Hand non-help targets to the operating system's default application.
        QDesktopServices.openUrl(url)

    def _open_wiki_link(self, url: QUrl) -> None:
        """Open an offline article, a bundled attachment or an explicit web link."""
        if url.scheme() in ('http', 'https', 'mailto'):
            QDesktopServices.openUrl(url)
            return

        if not url.isLocalFile():
            return

        root = self._help_files.wiki_root.resolve()
        path = Path(url.toLocalFile()).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            return

        if path.parent == root and path.suffix == '.html':
            page   = self._help_files.wiki_page_id(path)
            target = QUrl()
            target.setPath(page)
            if url.hasFragment():
                target.setFragment(url.fragment())
            self.internal_page_requested.emit(target.toString())
        elif path.relative_to(root).parts[0] in ('files', 'images'):
            QDesktopServices.openUrl(url)

    def _local_help_page(self, url: QUrl) -> O[str]:
        """Return the help-relative path for a local URL beneath the article root."""
        path = Path(url.toLocalFile()).resolve()
        root = self._help_files.root.resolve()
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            return None

    def _open_internal_page(self,
                            relative_path : str,
                            *,
                            fragment      : str = '',
                            ) -> bool:
        """Emit a contained article request while retaining its heading fragment."""
        if not relative_path:
            return False

        # Resolve and validate the target before exposing it as overlay navigation.
        page = self._help_files.relative_page_path(relative_path)
        try:
            path = self._help_files.resolve_path(page)
        except ValueError:
            return False

        if path.suffix.lower() == '.md' and path.is_file():
            if fragment:
                url = QUrl()
                url.setPath(page)
                url.setFragment(fragment)
                page = url.toString()
            self.internal_page_requested.emit(page)
            return True

        return False
