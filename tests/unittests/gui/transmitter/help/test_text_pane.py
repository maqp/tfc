"""Test help rendering and explicit internal/external link routing."""

import os
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast, ClassVar, Optional as O
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QRect, QRectF, Qt, QUrl
from PySide6.QtGui import (
    QColor,
    QFont,
    QImage,
    QPainter,
    QPixmap,
    QTextBlockFormat,
    QTextCursor,
    QTextDocument,
    QTextFormat,
    QTextImageFormat,
)
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication

from src.gui.common.theme.colors import HELP_NOTE, HELP_TIP
from src.gui.transmitter.help.help_files import HelpFiles
from src.gui.transmitter.help.image_viewer import HelpImageViewer
from src.gui.transmitter.help.text_pane import TextPane


class TestTextPane(unittest.TestCase):
    """Route article paths through filesystem containment before rendering or requesting navigation."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for real document layout and scrolling."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Create distinct documents under a real help root and one outside it."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name) / 'articles'
        self.root.mkdir()
        self.first = self.root / 'first.md'
        self.first.write_text('# Alice article\n\n' + '\n\n'.join('Paragraph ' + str(i) + ': ' + 'words ' * 20 for i in range(150)), encoding='utf-8')
        self.second = self.root / 'nested' / 'second.md'
        self.second.parent.mkdir()
        self.second.write_text('# Bob article\n\nDistinct second page', encoding='utf-8')
        self.outside = Path(self.directory.name) / 'secret.md'
        self.outside.write_text('PRIVATE CONTENT', encoding='utf-8')
        self.wiki = Path(self.directory.name) / 'wiki'
        self.wiki.mkdir()

        class TestFiles(HelpFiles):
            """Resolve articles and assets against isolated test directories."""

            root         = self.root
            wiki_root    = self.wiki
            general_page = 'first.md'

        self.files = TestFiles
        self.pane = TextPane(self.files)
        self.pane.resize(500, 300)
        self.pane.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Delete the text document before cleaning up its filesystem resources."""
        self.pane.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_browser_is_read_only_and_leaves_link_opening_to_explicit_routing(self) -> None:
        """Qt must not independently follow links as well as the application slot."""
        self.assertTrue(self.pane.isReadOnly())
        self.assertFalse(self.pane.openLinks())
        self.assertFalse(self.pane.openExternalLinks())
        self.assertEqual(self.pane.open_page('help/nested/second.md'), 'nested/second.md')
        self.assertIn('Bob article', self.pane.toPlainText())
        self.assertNotIn('Alice article', self.pane.toPlainText())
        self.assertEqual(self.pane.document().baseUrl(), QUrl.fromLocalFile(str(self.second.parent) + '/'))

    def test_image_dimensions_and_alignment_preserve_requested_sizes_and_aspect_ratio(self) -> None:
        """Render pixel dimensions and standalone-image alignment without visible attribute text."""
        image = QImage(640, 320, QImage.Format.Format_RGB32)
        image.fill('red')
        self.assertTrue(image.save(str(self.root / 'diagram.png')))

        cases = (('{width=320 align=left}',              320,   0, Qt.AlignmentFlag.AlignLeft,    320, 160),
                 ('{align=center width=200 height=100}', 200, 100, Qt.AlignmentFlag.AlignHCenter, 200, 100),
                 ('{height=80 align=right}',               0,  80, Qt.AlignmentFlag.AlignRight,   160,  80),
                 ('{width=100}',                         100,   0, Qt.AlignmentFlag.AlignLeft,    100,  50),
                 ('{height=50}',                           0,  50, Qt.AlignmentFlag.AlignLeft,    100,  50),
                 ('{align=center}',                        0,   0, Qt.AlignmentFlag.AlignHCenter, 640, 320),
                 ('',                                      0,   0, Qt.AlignmentFlag.AlignLeft,    640, 320))
        for attributes, width, height, alignment, rendered_width, rendered_height in cases:
            with self.subTest(attributes=attributes):
                self.first.write_text(f'![Diagram](diagram.png){attributes}', encoding='utf-8')
                self.pane.open_page('first.md')
                QCoreApplication.processEvents()

                cursor = QTextCursor(self.pane.document())
                cursor.movePosition(QTextCursor.MoveOperation.NextCharacter, QTextCursor.MoveMode.KeepAnchor)
                image_format = cursor.charFormat().toImageFormat()
                self.assertEqual((image_format.width(), image_format.height()), (width, height))
                self.assertEqual(cursor.blockFormat().alignment(), alignment)
                self.assertEqual(self.pane.toPlainText(), '\ufffc')

                expected_width  = float(rendered_width)
                expected_height = float(rendered_height)
                if not width and not height:
                    expected_width  = min(640, self.pane.document().textWidth()
                                          - 2 * self.pane.document().documentMargin())
                    expected_height = expected_width / 2

                line = cursor.block().layout().lineAt(0)
                self.assertAlmostEqual(float(line.naturalTextWidth()), float(expected_width))
                self.assertGreaterEqual(float(line.height()), float(expected_height))
                self.assertLess(float(line.height()), float(expected_height) + 2)

                resource = self.pane.document().resource(QTextDocument.ResourceType.ImageResource, QUrl('diagram.png'))
                self.assertEqual(resource.size(), image.size())

    def test_smooth_images_convert_pixmaps_and_delegate_missing_resources(self) -> None:
        """Draw pixmap resources through images and retain Qt's missing-image fallback."""
        document = self.pane.document()
        image    = QImage(40, 20, QImage.Format.Format_RGB32)
        image.fill('red')
        document.addResource(QTextDocument.ResourceType.ImageResource, QUrl('test-image'), QPixmap.fromImage(image))
        image_format = QTextImageFormat()
        image_format.setName('test-image')
        canvas = QImage(80, 40, QImage.Format.Format_RGB32)
        canvas.fill('white')
        painter = QPainter(canvas)
        try:
            self.pane._smooth_images.drawObject(painter, QRect(0, 0, 40, 20), document, 0, image_format)
            self.assertEqual(canvas.pixelColor(10, 10).name(), '#ff0000')
            image_format.setName('missing-image')
            handler = Mock()
            with patch.object(self.pane._smooth_images, '_image_handler', handler):
                self.pane._smooth_images.drawObject(painter, QRectF(0, 0, 40, 20), document, 0, image_format)
            handler.drawObject.assert_called_once_with(painter, QRectF(0, 0, 40, 20), document, 0, image_format)
        finally:
            painter.end()

    def test_image_layout_leaves_code_examples_prose_and_invalid_attributes_literal(self) -> None:
        """Consume attributes only after rendered images and retain invalid authoring text."""
        source = ('{width=200 align=right}\n\n'
                  '`![Inline example](diagram.png){width=320 align=center}`\n\n'
                  '```markdown\n![Fenced example](diagram.png){width=320 align=center}\n```\n\n'
                  '![Invalid](diagram.png){width=0 align=middle}')
        self.first.write_text(source, encoding='utf-8')
        self.pane.open_page('first.md')

        text = self.pane.toPlainText()
        self.assertIn('{width=200 align=right}', text)
        self.assertIn('![Inline example](diagram.png){width=320 align=center}', text)
        self.assertIn('![Fenced example](diagram.png){width=320 align=center}', text)
        self.assertIn('\ufffc{width=0 align=middle}', text)
        self.assertEqual(text.count('\ufffc'), 1)
        self.assertEqual(self.pane.document().firstBlock().blockFormat().alignment(), Qt.AlignmentFlag.AlignLeft)

    def test_multiple_image_layouts_are_independent_and_reload_uses_current_attributes(self) -> None:
        """Apply every image's own dimensions without retaining attributes from an earlier render."""
        for width in (120, 240):
            with self.subTest(width=width):
                self.first.write_text(f'![First](diagram.png){{width={width} align=left}}\n\n'
                                      '![Second](diagram.png){height=80 align=right}', encoding='utf-8')
                self.pane.open_page('first.md')
                document = self.pane.document()

                for block, expected_width, expected_height, alignment in (
                        (document.firstBlock(), width,  0, Qt.AlignmentFlag.AlignLeft),
                        (document.lastBlock(),      0, 80, Qt.AlignmentFlag.AlignRight)):
                    cursor = QTextCursor(block)
                    cursor.movePosition(QTextCursor.MoveOperation.NextCharacter, QTextCursor.MoveMode.KeepAnchor)
                    image_format = cursor.charFormat().toImageFormat()
                    self.assertEqual((image_format.width(), image_format.height()), (expected_width, expected_height))
                    self.assertEqual(cursor.blockFormat().alignment(), alignment)
                self.assertNotIn('{', self.pane.toPlainText())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_alert_titles_and_continuations_keep_their_color_within_each_quote(self) -> None:
        """Style alert titles and each quoted paragraph, leaving ordinary quotes alone."""
        self.first.write_text('> [!NOTE]\n'
                              '> First line\n>\n> Second paragraph\n\n'
                              'Regular paragraph\n\n> Ordinary quote\n\n'
                              '> [!TIP]\n', encoding='utf-8')
        self.pane.open_page('first.md')

        document = self.pane.document()
        note     = document.find('Note', 0, QTextDocument.FindFlag.FindCaseSensitively)
        tip      = document.find('Tip', 0, QTextDocument.FindFlag.FindCaseSensitively)
        self.assertFalse(note.isNull())
        self.assertFalse(tip.isNull())
        self.assertEqual(note.charFormat().foreground().color(), QColor(HELP_NOTE))
        self.assertEqual(tip.charFormat().foreground().color(), QColor(HELP_TIP))
        self.assertEqual(note.charFormat().fontWeight(), QFont.Weight.Bold)
        self.assertEqual(note.block().text(), 'Note\u2028First line')
        for text, expected in (('Second paragraph', HELP_NOTE), ('Regular paragraph', ''), ('Ordinary quote', '')):
            with self.subTest(text=text):
                cursor = document.find(text)
                self.assertFalse(cursor.isNull())
                self.assertEqual(cursor.blockFormat().stringProperty(QTextFormat.Property.UserProperty), expected)

        image  = self.pane.viewport().grab().toImage()
        layout = document.documentLayout()
        end    = document.find('Second paragraph').block()
        x      = int(document.documentMargin()) + 1
        top    = int(layout.blockBoundingRect(note.block()).top())
        bottom = int(layout.blockBoundingRect(end).bottom())
        for y in range(top + 1, bottom):
            self.assertEqual(image.pixelColor(x, y), QColor(HELP_NOTE))

    def test_painting_a_partial_viewport_keeps_later_alert_rules_outside_the_clip(self) -> None:
        """Draw the visible rule during a partial repaint and stop before the next alert."""
        self.first.write_text('> [!NOTE]\n> Visible note\n\n'
                              + 'Paragraph\n\n' * 30
                              + '> [!TIP]\n> Later tip\n', encoding='utf-8')
        self.pane.open_page('first.md')

        self.app.processEvents()
        viewport = self.pane.viewport()
        painter  = Mock(spec=QPainter)
        with patch('src.gui.transmitter.help.text_pane.QPainter', return_value=painter):
            viewport.repaint(QRect(0, 0, viewport.width(), 100))
        painter.fillRect.assert_called_once()
        self.assertEqual(painter.fillRect.call_args.args[1], QColor(HELP_NOTE))

    def test_centers_prose_and_preserves_alert_and_center_examples_in_code(self) -> None:
        """Keep the Markdown markers in fenced examples and center only rendered prose."""
        self.first.write_text('\ue000\n\n<center>Centered prose</center>\n\n'
                              '```markdown\n<center>Example</center>\n> [!NOTE]\n```\n', encoding='utf-8')
        self.pane.open_page('first.md')

        document = self.pane.document()
        centered = document.find('Centered prose')
        example  = document.find('<center>Example</center>')
        self.assertFalse(centered.isNull())
        self.assertFalse(example.isNull())
        self.assertEqual(centered.block().text(), 'Centered prose')
        self.assertEqual(centered.blockFormat().alignment(), Qt.AlignmentFlag.AlignHCenter)
        self.assertEqual(example.blockFormat().alignment(), Qt.AlignmentFlag.AlignLeft)
        self.assertIn('> [!NOTE]', self.pane.toPlainText())
        self.assertIn('\ue000', self.pane.toPlainText())
        self.assertNotIn('\ue000\ue000', self.pane.toPlainText())

    def test_invalid_alert_marker_keeps_the_document_text(self) -> None:
        """Decline to style a malformed marker if Qt leaves one in the parsed text."""
        for text in ('[!Note', '[!Unknown]', 'Note]'):
            with self.subTest(text=text):
                document = QTextDocument(text)
                self.assertIsNone(self.pane._label_alert(QTextCursor(document), text, 0))
                self.assertEqual(document.toPlainText(), text)

    def test_heading_fragments_skip_empty_slugs_and_suffix_duplicate_headings(self) -> None:
        """Anchor rendered headings uniquely and jump to a requested heading after layout."""
        source = ('# Overview!\n\n# Overview!\n\n# !!!\n\n'
                  + self.first.read_text(encoding='utf-8')
                  + '\n\n## Target heading\n\nTarget contents')
        self.first.write_text(source, encoding='utf-8')

        self.assertEqual(self.pane.open_page('first.md#target-heading'), 'first.md')
        self.assertGreater(self.pane.verticalScrollBar().value(), 0)
        self.assertEqual(self.pane._heading_anchors, {'overview', 'overview-1', 'alice-article', 'target-heading'})

        anchors: list[str] = []
        block = self.pane.document().begin()
        while block.isValid():
            if block.blockFormat().headingLevel():
                cursor = QTextCursor(block)
                cursor.movePosition(QTextCursor.MoveOperation.NextCharacter, QTextCursor.MoveMode.KeepAnchor)
                anchors.extend(cursor.charFormat().anchorNames())
            block = block.next()
        self.assertEqual(anchors, ['overview', 'overview-1', 'alice-article', 'target-heading'])

        self.pane.open_page('nested/second.md')
        self.assertEqual(self.pane._heading_anchors, {'bob-article'})

    def test_fragment_only_links_scroll_known_headings_and_ignore_unknown_headings(self) -> None:
        """Keep fragment navigation on the visible article without requesting or launching a page."""
        self.pane.open_page('first.md')
        scroll_bar = self.pane.verticalScrollBar()
        selected   = QSignalSpy(self.pane.internal_page_requested)

        with patch('src.gui.transmitter.help.text_pane.QDesktopServices.openUrl') as desktop:
            scroll_bar.setValue(150)
            self.pane.anchorClicked.emit(QUrl('#missing'))
            self.assertEqual(scroll_bar.value(), 150)

            self.pane.anchorClicked.emit(QUrl('#alice-article'))
            self.assertLess(scroll_bar.value(), 150)
            self.assertEqual(self.pane.cursorForPosition(QPoint(0, 0)).block(), self.pane.document().firstBlock())
            self.assertEqual(selected.count(), 0)
            desktop.assert_not_called()

    def test_relative_and_local_article_links_retain_heading_fragments(self) -> None:
        """Preserve the target heading through both internal article navigation routes."""
        selected = QSignalSpy(self.pane.internal_page_requested)
        local    = QUrl.fromLocalFile(str(self.second))
        local.setFragment('bob-article')

        with patch('src.gui.transmitter.help.text_pane.QDesktopServices.openUrl') as desktop:
            for url in (QUrl('nested/second.md#bob-article'), local):
                with self.subTest(url=url.toString()):
                    self.pane.anchorClicked.emit(url)
                    self.assertEqual(selected.at(selected.count() - 1), ['nested/second.md#bob-article'])
            self.assertEqual(selected.count(), 2)
            desktop.assert_not_called()

    def test_reload_preserves_scroll_when_requested_and_page_change_resets_it(self) -> None:
        """Rendering uses fresh file contents while retaining only an explicitly requested viewport."""
        self.pane.open_page('first.md')
        self.app.processEvents()
        bar = self.pane.verticalScrollBar()
        self.assertGreater(bar.maximum(), 300)
        bar.setValue(150)
        self.first.write_text(self.first.read_text(encoding='utf-8') + '\n\nReloaded version', encoding='utf-8')
        self.pane.open_page('first.md', preserve_scroll=True)
        self.assertEqual(bar.value(), 150)
        self.assertIn('Reloaded version', self.pane.toPlainText())
        self.pane.open_page('nested/second.md')
        self.assertEqual(bar.value(), 0)
        self.assertNotIn('Reloaded version', self.pane.toPlainText())

    def test_invalid_path_falls_back_to_general_article_and_missing_page_shows_feedback(self) -> None:
        """An escape path never becomes an article, while an absent internal file explains its failure."""
        self.assertEqual(self.pane.open_page('../secret.md'), 'first.md')
        self.assertIn('Alice article', self.pane.toPlainText())
        self.assertNotIn('PRIVATE CONTENT', self.pane.toPlainText())
        self.assertEqual(self.pane.open_page('missing.md'), 'missing.md')
        self.assertIn('Help page unavailable', self.pane.toPlainText())
        self.assertNotIn('Alice article', self.pane.toPlainText())

    def test_existing_relative_and_absolute_articles_request_exact_internal_page_once(self) -> None:
        """Send the article paths for internal links without launching the desktop handler."""
        selected = QSignalSpy(self.pane.internal_page_requested)
        with patch('src.gui.transmitter.help.text_pane.QDesktopServices.openUrl') as desktop:
            self.pane.anchorClicked.emit(QUrl('nested/second.md'))
            self.assertEqual(selected.count(), 1)
            self.assertEqual(selected.at(0), ['nested/second.md'])
            self.pane.anchorClicked.emit(QUrl.fromLocalFile(str(self.first)))
            self.assertEqual(selected.count(), 2)
            self.assertEqual(selected.at(1), ['first.md'])
            desktop.assert_not_called()
        self.assertFalse(self.pane._open_internal_page(''))

    def test_sized_linked_image_opens_attachment_and_sibling_markdown_stays_inside_help(self) -> None:
        """Keep an image's attachment link and resolve both targets relative to the visible article."""
        image_path = self.root / 'diagram.png'
        image      = QImage(640, 320, QImage.Format.Format_RGB32)
        image.fill('red')
        self.assertTrue(image.save(str(image_path)))
        self.second.write_text('[![Diagram](../diagram.png){width=120 align=center}](../diagram.png)', encoding='utf-8')
        sibling = self.second.with_name('third.md')
        sibling.write_text('# Sibling article', encoding='utf-8')
        self.pane.open_page('nested/second.md')
        QCoreApplication.processEvents()

        cursor = QTextCursor(self.pane.document())
        cursor.movePosition(QTextCursor.MoveOperation.NextCharacter, QTextCursor.MoveMode.KeepAnchor)
        image_format = cursor.charFormat().toImageFormat()
        self.assertTrue(image_format.isAnchor())
        self.assertEqual(image_format.anchorHref(), '../diagram.png')
        self.assertEqual(image_format.width(), 120)

        cursor.setPosition(0)
        image_position = self.pane.cursorRect(cursor).topLeft() + QPoint(5, 5)
        selected = QSignalSpy(self.pane.internal_page_requested)
        with patch('src.gui.transmitter.help.text_pane.QDesktopServices.openUrl') as desktop:
            QTest.mouseClick(self.pane.viewport(), Qt.MouseButton.LeftButton, pos=image_position)
            desktop.assert_called_once_with(QUrl.fromLocalFile(str(image_path)))
            self.assertEqual(selected.count(), 0)

            desktop.reset_mock()
            self.pane.anchorClicked.emit(QUrl('third.md'))
            self.assertEqual(selected.count(), 1)
            self.assertEqual(selected.at(0), ['nested/third.md'])
            desktop.assert_not_called()

    def test_external_missing_and_traversal_links_use_desktop_handler_without_internal_request(self) -> None:
        """Targets that cannot be opened as contained articles retain the existing desktop-routing behavior."""
        selected = QSignalSpy(self.pane.internal_page_requested)
        targets = [QUrl('https://example.invalid/help'), QUrl.fromLocalFile(str(self.outside)),
                   QUrl('missing.md'), QUrl('../secret.md'), QUrl.fromLocalFile(str(self.root / 'missing.md'))]
        for url in targets:
            with self.subTest(url=url.toString()), patch('src.gui.transmitter.help.text_pane.QDesktopServices.openUrl') as desktop:
                self.pane.anchorClicked.emit(url)
                desktop.assert_called_once_with(url)
                self.assertEqual(selected.count(), 0)

    def test_symlink_escape_is_not_classified_as_an_internal_article(self) -> None:
        """A file URL inside the lexical help path still requires its resolved path to stay inside."""
        alias = self.root / 'escaped.md'
        alias.symlink_to(self.outside)
        url = QUrl.fromLocalFile(str(alias))
        selected = QSignalSpy(self.pane.internal_page_requested)
        with patch('src.gui.transmitter.help.text_pane.QDesktopServices.openUrl') as desktop:
            self.pane.anchorClicked.emit(url)
            desktop.assert_called_once_with(url)
            self.assertEqual(selected.count(), 0)

    def test_wiki_uses_resolved_page_ids_and_trims_only_trailing_list_breaks(self) -> None:
        """Render the installed HTML and retain line breaks within items and prose."""
        article = self.wiki / 'use_guide.html'
        article.write_text('<ul><li>First<br>continued<br></li><li>Second</li></ul>'
                           '<p>Outside the list<br></p>', encoding='utf-8')

        self.assertEqual(self.pane.open_page('use_guide.md'), 'Help.md')
        document = self.pane.document()
        self.assertEqual(document.baseUrl(), QUrl.fromLocalFile(str(self.wiki) + '/'))
        self.assertEqual(document.begin().text(), 'First\u2028continued')
        self.assertEqual(document.begin().next().text(), 'Second')
        self.assertEqual(document.lastBlock().text(), 'Outside the list\u2028')

    def test_unreadable_wiki_article_shows_a_load_error(self) -> None:
        """Replace the previous article with an error when installed HTML cannot be decoded."""
        self.pane.open_page('first.md')
        (self.wiki / 'Home.html').write_bytes(b'\xff')

        self.assertEqual(self.pane.open_page('Home.md'), 'Home.md')
        self.assertEqual(self.pane.toPlainText(), 'The installed help page could not be loaded.')

    def test_wiki_alert_rule_spans_the_title_and_body_only(self) -> None:
        """Draw the wiki alert's accent down to its last paragraph."""
        (self.wiki / 'Home.html').write_text(
            '<div class="markdown-alert markdown-alert-note">'
            '<p class="markdown-alert-title">Note</p><p>Alert body</p></div>'
            '<p>Ordinary paragraph</p>', encoding='utf-8')
        self.pane.open_page('Home.md')

        document = self.pane.document()
        layout   = document.documentLayout()
        title    = document.find('Note')
        body     = document.find('Alert body')
        prose    = document.find('Ordinary paragraph')
        accent   = title.charFormat().foreground().color()
        canvas   = self.pane.viewport().grab().toImage()
        scale    = canvas.devicePixelRatio()
        rule_x   = round((document.documentMargin() + 1) * scale)

        self.assertEqual(accent, QColor('#79b8ff'))
        for paragraph in (title, body):
            with self.subTest(text=paragraph.selectedText()):
                center = layout.blockBoundingRect(paragraph.block()).center()
                self.assertEqual(canvas.pixelColor(rule_x, round(center.y() * scale)), accent)
        prose_center = layout.blockBoundingRect(prose.block()).center()
        self.assertNotEqual(canvas.pixelColor(rule_x, round(prose_center.y() * scale)), accent)

    def test_wiki_code_block_background_is_rectangular_across_blank_and_wrapped_lines(self) -> None:
        """Fit long lines inside the background while preserving preformatted text."""
        long_line = '    ' + 'UnbrokenText' * 10
        (self.wiki / 'Home.html').write_text(
            f'<html><body><pre><code>    First line\n{long_line}\n\n    Last line</code></pre><p>Prose</p></body></html>')
        self.pane.open_page('Home.md')

        document   = self.pane.document()
        layout     = document.documentLayout()
        first_line = document.begin()
        last_line  = document.find('Last line').block()
        prose      = document.lastBlock()
        canvas     = self.pane.viewport().grab().toImage()
        scale      = canvas.devicePixelRatio()

        first_rect = layout.blockBoundingRect(first_line)
        last_rect  = layout.blockBoundingRect(last_line)
        inside     = round((first_rect.right() - 2) * scale)
        outside    = round((first_rect.right() + 1) * scale)
        top        = round(first_rect.center().y() * scale)
        bottom     = round(last_rect.center().y() * scale)
        prose_y    = round(layout.blockBoundingRect(prose).center().y() * scale)
        background = canvas.pixelColor(outside, prose_y).name()

        self.assertEqual(self.pane.toPlainText(), f'    First line\n{long_line}\n\n    Last line\nProse')
        self.assertGreater(first_line.next().layout().lineCount(), 1)
        self.assertEqual(self.pane.horizontalScrollBar().maximum(), 0)
        self.assertNotIn(background, {canvas.pixelColor(inside, y).name() for y in range(top, bottom + 1)})
        self.assertEqual({canvas.pixelColor(outside, y).name() for y in range(top, bottom + 1)}, {background})
        self.assertEqual(prose.blockFormat().lineHeight(), 155)

    def test_wiki_image_paragraphs_drop_proportional_spacing_but_prose_keeps_it(self) -> None:
        """Keep the prose line height without adding proportional leading around images."""
        (self.wiki / 'Home.html').write_text(
            '<p style="line-height: 150%"><img src="diagram.png" width="80" height="40"></p>'
            '<p style="line-height: 150%">Prose</p>', encoding='utf-8')
        self.pane.open_page('Home.md')

        document = self.pane.document()
        self.assertEqual(document.begin().blockFormat().lineHeightType(),
                         QTextBlockFormat.LineHeightTypes.SingleHeight.value)
        self.assertEqual(document.lastBlock().blockFormat().lineHeightType(),
                         QTextBlockFormat.LineHeightTypes.ProportionalHeight.value)
        self.assertEqual(document.lastBlock().blockFormat().lineHeight(), 150)

    def test_wiki_heading_links_scroll_within_the_visible_article(self) -> None:
        """Use the installed HTML anchor for both opening an article and navigating within it."""
        (self.wiki / 'Home.html').write_text('<h1 id="start">Start</h1>' + '<p>Paragraph</p>' * 50
                                           + '<h2 id="target">Target</h2>', encoding='utf-8')
        self.pane.open_page('Home.md#target')
        scroll_bar      = self.pane.verticalScrollBar()
        target_position = scroll_bar.value()
        self.assertGreater(target_position, 0)

        selected = QSignalSpy(self.pane.internal_page_requested)
        self.pane.anchorClicked.emit(QUrl('#start'))
        self.assertLess(scroll_bar.value(), target_position)
        self.assertEqual(self.pane.cursorForPosition(QPoint(0, 0)).block(), self.pane.document().firstBlock())
        self.assertEqual(selected.count(), 0)

    def test_wiki_links_route_articles_and_bundled_attachments(self) -> None:
        """Keep article navigation inside Help and open allowed files or explicit web links."""
        for page in ('Home.html', 'use_guide.html'):
            (self.wiki / page).write_text('<p>Wiki page</p>', encoding='utf-8')
        (self.wiki / 'files').mkdir()
        attachment = self.wiki / 'files' / 'build notes.txt'
        attachment.touch()
        (self.wiki / 'help.css').touch()
        (self.wiki / 'outside.html').symlink_to(self.outside)
        self.pane.open_page('Home.md')

        selected = QSignalSpy(self.pane.internal_page_requested)
        with patch('src.gui.transmitter.help.text_pane.QDesktopServices.openUrl') as desktop:
            self.pane.anchorClicked.emit(QUrl('use_guide.html#start'))
            self.pane.anchorClicked.emit(QUrl('Home.html'))
            for target in ('qrc:/help', 'missing.html', '../secret.md', 'outside.html', 'help.css'):
                self.pane.anchorClicked.emit(QUrl(target))
            self.assertEqual(selected.count(), 2)
            self.assertEqual(selected.at(0), ['Help.md#start'])
            self.assertEqual(selected.at(1), ['Home.md'])
            desktop.assert_not_called()

            for address, expected in ((QUrl('files/build%20notes.txt'), QUrl.fromLocalFile(str(attachment))),
                                      (QUrl('https://example.invalid/help'), QUrl('https://example.invalid/help'))):
                with self.subTest(address=address.toString()):
                    self.pane.anchorClicked.emit(address)
                    desktop.assert_called_once_with(expected)
                    desktop.reset_mock()
            self.assertEqual(selected.count(), 2)

    def open_illustration(self, image: O[QImage | QPixmap]) -> QPoint:
        """Render an illustration and return a viewport point just inside its left edge."""
        self.first.write_text('![Diagram](diagram.png){width=80 height=40}', encoding='utf-8')
        self.pane.open_page('first.md')
        document = self.pane.document()
        if image is not None:
            source = QUrl.fromLocalFile(str(self.root / 'diagram.png'))
            document.addResource(QTextDocument.ResourceType.ImageResource, source, image)
        self.app.processEvents()
        return self.pane.cursorRect(QTextCursor(document)).topLeft() + QPoint(2, 5)

    def test_clicking_a_plain_illustration_opens_a_full_screen_viewer(self) -> None:
        """Open decoded images and pixmaps in the viewer owned by the help pane."""
        image = QImage(80, 40, QImage.Format.Format_RGB32)
        image.fill(QColor('red'))
        for resource in (image, QPixmap.fromImage(image)):
            with self.subTest(resource=type(resource).__name__):
                position = self.open_illustration(resource)
                QTest.mouseClick(self.pane.viewport(), Qt.MouseButton.LeftButton, pos=position)
                viewers = self.pane.findChildren(HelpImageViewer)
                self.assertEqual(len(viewers), 1)
                self.assertTrue(viewers[0].isFullScreen())
                viewers[0].close()
                QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_dragging_or_releasing_off_an_illustration_keeps_the_viewer_closed(self) -> None:
        """Show the hover cursor but require a short press and release on the same image."""
        image = QImage(80, 40, QImage.Format.Format_RGB32)
        image.fill(QColor('red'))
        start     = self.open_illustration(image)
        viewport  = self.pane.viewport()
        left      = Qt.MouseButton.LeftButton
        threshold = QApplication.startDragDistance()

        QTest.mouseMove(viewport, start)
        self.assertEqual(viewport.cursor().shape(), Qt.CursorShape.PointingHandCursor)

        QTest.mousePress(viewport, left, pos=start)
        QTest.mouseMove(viewport, start + QPoint(1, 0))
        QTest.mouseMove(viewport, start + QPoint(threshold, 0))
        QTest.mouseRelease(viewport, left, pos=start)
        self.assertEqual(self.pane.findChildren(HelpImageViewer), [])

        for end in (start + QPoint(threshold, 0), start - QPoint(4, 0)):
            with self.subTest(release_at=end):
                QTest.mousePress(viewport, left, pos=start)
                QTest.mouseRelease(viewport, left, pos=end)
                self.assertEqual(self.pane.findChildren(HelpImageViewer), [])

        QTest.mouseClick(viewport, Qt.MouseButton.RightButton, pos=start)
        self.assertEqual(self.pane.findChildren(HelpImageViewer), [])

    def test_missing_or_null_illustrations_do_not_open_a_viewer(self) -> None:
        """Leave the article visible when a clicked image has no usable pixels."""
        for resource in (None, QImage()):
            with self.subTest(resource=type(resource).__name__):
                position = self.open_illustration(resource)
                QTest.mouseClick(self.pane.viewport(), Qt.MouseButton.LeftButton, pos=position)
                self.assertEqual(self.pane.findChildren(HelpImageViewer), [])

    def test_inline_keyboard_key_does_not_open_an_image_viewer(self) -> None:
        """Treat rendered keyboard keys as article content during hover and click."""
        self.first.write_text('<kbd>Enter</kbd>', encoding='utf-8')
        self.pane.open_page('first.md')
        self.app.processEvents()
        cursor   = QTextCursor(self.pane.document())
        position = self.pane.cursorRect(cursor).topLeft() + QPoint(5, 5)
        viewport = self.pane.viewport()

        self.assertEqual(self.pane.toPlainText(), '\ufffc')
        QTest.mouseMove(viewport, position)
        self.assertNotEqual(viewport.cursor().shape(), Qt.CursorShape.PointingHandCursor)
        QTest.mouseClick(viewport, Qt.MouseButton.LeftButton, pos=position)
        self.assertEqual(self.pane.findChildren(HelpImageViewer), [])
