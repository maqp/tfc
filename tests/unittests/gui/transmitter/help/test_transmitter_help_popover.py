"""Test synchronized help navigation, reloading and installed Legal articles."""

import os
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt, QUrl
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QPushButton, QSplitter, QWidget

from src.gui.transmitter.help.help_files import TRANSMITTER_HELP_WIKI_LICENSE_PAGE, HelpFiles, HelpPage
from src.gui.transmitter.help.render_wiki import render_wiki
from src.gui.transmitter.help.transmitter_help_popover import TransmitterHelpPopover


class TestTransmitterHelpPopover(unittest.TestCase):
    """Keep page identity consistent across document, title, and contents."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for real help surfaces."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create an owned help popover without launching external applications."""
        self.owner = QWidget()
        self.owner.resize(1000, 760)
        self.owner.show()
        self.popover = TransmitterHelpPopover(self.owner, accent_color='#123456')
        self.popover.resize(900, 650)
        self.popover.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Delete owned popovers and flush deferred Qt deletion."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_layout_and_accent_updates_keep_the_current_article(self) -> None:
        """Changing the accent cannot navigate to another article or lose its title."""
        split = self.popover.findChild(QSplitter)
        self.assertIsInstance(split, QSplitter)
        self.assertFalse(split.childrenCollapsible())
        self.assertEqual(self.popover._window_title.textFormat(), Qt.TextFormat.PlainText)
        page = self.popover.current_page
        self.popover.set_accent_color('#abcdef')
        self.assertEqual(self.popover.current_page, page)
        self.assertEqual(self.popover.windowTitle(), 'TFC Help - Overview')
        self.assertEqual(self.popover._window_title.text(), self.popover.windowTitle())
        self.assertIn('#abcdef', self.popover.styleSheet())
        self.assertNotIn('#123456', self.popover.styleSheet())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_legal_section_opens_each_rendered_article_inside_help(self) -> None:
        """Selecting a Legal article displays the installed text and synchronizes its title."""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'Help.md').write_text('# Overview\n')
            (root / TRANSMITTER_HELP_WIKI_LICENSE_PAGE).write_text('# GNU Free Documentation License\n')
            render_wiki(root, transmitter=True)
            with patch.object(HelpFiles, 'wiki_root', root):
                popover = TransmitterHelpPopover(self.owner)
                popover.resize(900, 650)
                popover.show()
                self.app.processEvents()

                articles = (('legal.md', 'Legal Overview', 'Tor is a trademark of The Tor Project'),
                            ('LICENSE.md', 'TFC License', 'GNU GENERAL PUBLIC LICENSE'),
                            ('LICENSE-3RD-PARTY.md', 'Third-Party Licenses', 'BSD 3-Clause License'),
                            (TRANSMITTER_HELP_WIKI_LICENSE_PAGE, 'Wiki License', 'GNU Free Documentation License'))
                for page, title, content in articles:
                    with self.subTest(page=page):
                        item   = popover._toc._items_by_path[page]
                        parent = item.parent()
                        assert parent is not None
                        self.assertEqual(parent.text(0), 'Legal')
                        popover._toc.itemClicked.emit(item, 0)
                        self.assertEqual(popover.current_page, page)
                        self.assertEqual(popover._window_title.text(), f'TFC Help - {title}')
                        self.assertIn(content, popover._help_text.toPlainText())

                popover.open_page('LICENSE-3RD-PARTY.md')
                popover._help_text.anchorClicked.emit(QUrl('#gnu-free-documentation-license-version-13-3-november-2008'))
                self.assertGreater(popover._help_text.verticalScrollBar().value(), 0)
                self.assertEqual(popover.current_page, 'LICENSE-3RD-PARTY.md')

    def test_reload_reads_new_contents_preserves_scroll_and_different_page_resets_it(self) -> None:
        """Re-selecting the visible article reloads it without jumping to the top."""
        with TemporaryDirectory() as directory:
            root = Path(directory)
            article = root / 'first.md'
            paragraphs = '\n\n'.join(f'Paragraph {index}: ' + 'help text ' * 20 for index in range(120))
            article.write_text('# First version\n\n' + paragraphs, encoding='utf-8')
            (root / 'second.md').write_text('# Second article\n\nDifferent body', encoding='utf-8')

            class TestFiles(HelpFiles):
                toc = (HelpPage('First', 'first.md'), HelpPage('Second', 'second.md'))
                general_page = 'first.md'

            TestFiles.root = root
            with patch('src.gui.transmitter.help.transmitter_help_popover.HelpFiles', TestFiles):
                popover = TransmitterHelpPopover(self.owner, initial_page='first.md')
            popover.resize(900, 650)
            popover.show()
            self.app.processEvents()
            bar = popover._help_text.verticalScrollBar()
            self.assertGreater(bar.maximum(), 0)
            position = bar.maximum() // 2
            bar.setValue(position)
            article.write_text('# Reloaded version\n\n' + paragraphs, encoding='utf-8')
            popover._toc.itemClicked.emit(popover._toc._items_by_path['first.md'], 0)
            self.assertIn('Reloaded version', popover._help_text.toPlainText())
            self.assertEqual(bar.value(), position)
            popover._toc.itemActivated.emit(popover._toc._items_by_path['second.md'], 0)
            self.assertEqual(popover.current_page, 'second.md')
            self.assertIn('Second article', popover._help_text.toPlainText())
            self.assertEqual(bar.value(), 0)
            self.assertEqual(popover._window_title.text(), 'TFC Help - Second')
            popover.open_page('../outside.md')
            self.assertEqual(popover.current_page, 'first.md')
            self.assertEqual(popover._window_title.text(), 'TFC Help - First')

    def test_close_finishes_once_without_accepting_or_rejecting_an_operation(self) -> None:
        """Closing informational help cannot confirm any privileged action."""
        finished = QSignalSpy(self.popover.finished)
        accepted, rejected = QSignalSpy(self.popover.accepted), QSignalSpy(self.popover.rejected)
        next(button for button in self.popover.findChildren(QPushButton) if button.text() == 'Close').click()
        self.assertEqual(finished.count(), 1)
        self.assertEqual(accepted.count(), 0)
        self.assertEqual(rejected.count(), 0)
