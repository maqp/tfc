"""Test scoped stylesheet fragments and their effect on real scrollbars.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import re
import unittest

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QApplication, QScrollArea, QWidget

from src.gui.common.theme import qss
from src.gui.common.theme.colors import BUTTON_CARD


def declarations(stylesheet: str) -> dict[str, dict[str, str]]:
    """Read generated selector/declaration pairs without depending on whitespace layout."""
    rules: dict[str, dict[str, str]] = {}
    for match in re.finditer(r'(?P<selectors>[^{}]+)\{(?P<body>[^{}]*)}', stylesheet):
        selectors, body = match.group('selectors', 'body')
        properties = dict(part.strip().split(':', 1) for part in body.split(';') if part.strip())
        properties = {name.strip(): value.strip() for name, value in properties.items()}
        for selector in selectors.split(','):
            rules.setdefault(selector.strip(), {}).update(properties)
    return rules


class TestQss(unittest.TestCase):
    """Observe selector boundaries, palette association, and real Qt scrollbar dimensions."""

    @classmethod
    def setUpClass(cls) -> None:
        """Keep the application alive during stylesheet installation and rendering."""
        cls.app = QApplication.instance() or QApplication([])

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_transparent_labels_include_only_requested_color_and_weight(self) -> None:
        """An inherited foreground stays inherited; explicit status styling keeps its chosen color."""
        self.assertEqual(qss.transparent_label_qss(), 'background: transparent;')
        self.assertEqual(qss.transparent_label_qss('#ff0000'), 'background: transparent; color: #ff0000;')
        self.assertEqual(qss.transparent_label_qss(font_weight=700), 'background: transparent; font-weight: 700;')
        self.assertEqual(qss.transparent_label_qss('#123456', font_weight='bold'),
                         'background: transparent; color: #123456; font-weight: bold;')
        self.assertEqual(qss.status_label_qss(), 'background: transparent;')
        self.assertEqual(qss.status_label_qss('#ff8540'), 'background: transparent; color: #ff8540;')

    def test_settings_inputs_share_the_editor_and_dropdown_style(self) -> None:
        """Keep settings inputs scoped and use the same surface for the field and its menu."""
        scope = 'QWidget#SerialSettings'
        rules = declarations(qss.settings_input_qss(scope, '#102030', '#868d94'))
        self.assertEqual(rules[f'{scope} QComboBox'], rules[f'{scope} QLineEdit'])
        self.assertEqual(rules[f'{scope} QComboBox']['background'], BUTTON_CARD)
        self.assertEqual(rules[f'{scope} QComboBox QAbstractItemView']['background'], BUTTON_CARD)
        self.assertEqual(rules[f'{scope} QLineEdit']['selection-background-color'], '#102030')
        self.assertEqual(rules[f'{scope} QLineEdit:focus']['border'], '1px solid #868d94')
        self.assertTrue(all(selector.startswith(scope) for selector in rules))

    def test_settings_time_input_uses_the_scoped_palette_and_custom_arrows(self) -> None:
        """Keep the time field and its flat step buttons consistent with Settings."""
        scope  = 'QWidget#Schedule'
        editor = f'{scope} QTimeEdit'
        rules  = declarations(qss.settings_time_input_qss(scope, '#102030', '#868d94'))

        self.assertEqual(rules[editor]['background'], BUTTON_CARD)
        self.assertEqual(rules[editor]['selection-background-color'], '#102030')
        self.assertEqual(rules[f'{editor}:focus']['border-color'], '#868d94')
        self.assertEqual(rules[f'{editor} QLineEdit']['background'], 'transparent')
        for direction in ('up', 'down'):
            self.assertEqual(rules[f'{editor}::{direction}-button']['background'], BUTTON_CARD)
            self.assertEqual(rules[f'{editor}::{direction}-button']['subcontrol-origin'], 'padding')
            self.assertEqual(rules[f'{editor}::{direction}-arrow']['image'], 'none')
        self.assertTrue(all(selector.startswith(scope) for selector in rules))

    def test_default_scrollbars_have_scoped_parts_and_standard_interaction_palette(self) -> None:
        """Every scrollbar part stays beneath the requested widget selector."""
        rules = declarations(qss.scrollbar_qss('QScrollArea#Alice'))
        expected = set()
        for orientation in ('vertical', 'horizontal'):
            track = f'QScrollArea#Alice QScrollBar:{orientation}'
            expected.add(track)
            self.assertEqual(rules[track]['background'], '#575757')
            self.assertEqual(rules[track]['border'], 'none')
            self.assertNotIn('border-radius', rules[track])
            self.assertEqual(rules[track]['width' if orientation == 'vertical' else 'height'], '10px')
            handle = f'QScrollArea#Alice QScrollBar::handle:{orientation}'
            expected.update((handle, handle + ':hover', handle + ':pressed'))
            self.assertEqual(rules[handle]['background'], '#727272')
            self.assertEqual(rules[handle]['border-radius'], '4px')
            self.assertEqual(rules[handle]['min-height'], '24px')
            self.assertEqual(rules[handle]['min-width'], '24px')
            self.assertEqual(rules[handle + ':hover']['background'], '#15ad99')
            self.assertEqual(rules[handle + ':pressed']['background'], '#7aded1')
            for part in ('add-line', 'sub-line', 'add-page', 'sub-page'):
                selector = f'QScrollArea#Alice QScrollBar::{part}:{orientation}'
                expected.add(selector)
                self.assertEqual(rules[selector], {'background': 'transparent', 'border': '0'})
        self.assertEqual(set(rules), expected)

    def test_comma_separated_targets_receive_each_scrollbar_part(self) -> None:
        """A shared fragment must scope suffixes independently to Alice and Bob, including whitespace trimming."""
        rules = declarations(qss.scrollbar_qss(' QScrollArea#Alice , , QTextBrowser#Bob, ', '#102030'))
        self.assertEqual(len(rules), 32)
        for prefix in ('QScrollArea#Alice', 'QTextBrowser#Bob'):
            self.assertEqual(rules[f'{prefix} QScrollBar::handle:vertical:hover']['background'], '#102030')
            self.assertEqual(rules[f'{prefix} QScrollBar::handle:horizontal:pressed']['background'], '#868d94')
        self.assertTrue(all(selector.startswith(('QScrollArea#Alice QScrollBar', 'QTextBrowser#Bob QScrollBar'))
                            for selector in rules))

    def test_single_orientation_excludes_other_axis_and_preserves_explicit_overrides(self) -> None:
        """Caller-supplied geometry and interaction colors override the accent only for the selected axis."""
        for orientation in ('vertical', 'horizontal'):
            with self.subTest(orientation=orientation):
                rules = declarations(qss.scrollbar_qss('QScrollArea#Alice', '#102030', track='#010203',
                                                       handle='#040506', hover='#070809', pressed='#0a0b0c',
                                                       border='1px solid #aabbcc', track_radius=7, border_radius=3,
                                                       width=21, height=19, min_handle=12, orientations=(orientation,)))
                self.assertEqual(len(rules), 8)
                self.assertTrue(all(selector.endswith(orientation) or f':{orientation}:' in selector for selector in rules))
                track = rules[f'QScrollArea#Alice QScrollBar:{orientation}']
                self.assertEqual(track['background'], '#010203')
                self.assertEqual(track['border'], '1px solid #aabbcc')
                self.assertEqual(track['border-radius'], '7px')
                self.assertEqual(track['width' if orientation == 'vertical' else 'height'], '21px' if orientation == 'vertical' else '19px')
                handle = f'QScrollArea#Alice QScrollBar::handle:{orientation}'
                self.assertEqual(rules[handle]['background'], '#040506')
                self.assertEqual(rules[handle]['border-radius'], '3px')
                self.assertEqual(rules[handle]['min-height' if orientation == 'vertical' else 'min-width'], '12px')
                self.assertNotIn('min-width' if orientation == 'vertical' else 'min-height', rules[handle])
                self.assertEqual(rules[handle + ':hover']['background'], '#070809')
                self.assertEqual(rules[handle + ':pressed']['background'], '#0a0b0c')

    def test_transparent_scroll_area_styles_surface_and_children_without_global_rules(self) -> None:
        """Nested content inherits transparency while its scrollbar colors remain local."""
        rules = declarations(qss.scroll_area_transparent_qss('QScrollArea#Alice', '#102030',
                                                            track='#112233', handle='#445566'))
        self.assertEqual(rules['QScrollArea#Alice'], {'background': 'transparent', 'border': '0'})
        self.assertEqual(rules['QScrollArea#Alice > QWidget'], {'background': 'transparent'})
        self.assertEqual(rules['QScrollArea#Alice > QWidget > QWidget'], {'background': 'transparent'})
        self.assertEqual(rules['QScrollArea#Alice QScrollBar:vertical']['background'], '#112233')
        self.assertEqual(rules['QScrollArea#Alice QScrollBar::handle:horizontal']['background'], '#445566')
        self.assertTrue(all(selector.startswith('QScrollArea#Alice') for selector in rules))

    def test_text_browser_default_selection_uses_its_own_accent_and_vertical_scrollbar(self) -> None:
        """Two warning/help surfaces retain separate selection colors and do not add horizontal rules."""
        first = declarations(qss.text_browser_qss('QTextBrowser#Alice', '#102030'))
        second = declarations(qss.text_browser_qss('QTextBrowser#Bob', '#a0b0c0'))
        self.assertEqual(first['QTextBrowser#Alice'],
                         {'background': '#292929', 'border': '1px solid #484848', 'border-radius': '8px',
                          'color': '#e6e6e6', 'padding': '12px', 'selection-background-color': '#0c1723',
                          'selection-color': '#ffffff'})
        self.assertEqual(second['QTextBrowser#Bob']['selection-background-color'], '#737f8a')
        self.assertEqual(first['QTextBrowser#Alice QScrollBar:vertical']['border-radius'], '5px')
        self.assertEqual(first['QTextBrowser#Alice QScrollBar:vertical']['background'], '#3b3b3b')
        self.assertEqual(first['QTextBrowser#Alice QScrollBar::handle:vertical']['background'], '#4d4d4d')
        self.assertFalse(any('horizontal' in selector for selector in first))
        self.assertFalse(any('Bob' in selector for selector in first))
        self.assertFalse(any('Alice' in selector for selector in second))

    def test_text_browser_preserves_explicit_surface_and_selection_overrides(self) -> None:
        """Caller-provided warning surface colors must not be replaced by generated accent colors."""
        rules = declarations(qss.text_browser_qss('QTextBrowser#Notice', '#102030', background='#111111',
                                                  border='none', border_radius=2, color='#222222', padding=6,
                                                  track='#333333', track_radius=None, handle='#444444',
                                                  selection_background='#555555'))
        self.assertEqual(rules['QTextBrowser#Notice'],
                         {'background': '#111111', 'border': 'none', 'border-radius': '2px', 'color': '#222222',
                          'padding': '6px', 'selection-background-color': '#555555', 'selection-color': '#ffffff'})
        self.assertEqual(rules['QTextBrowser#Notice QScrollBar:vertical']['background'], '#333333')
        self.assertNotIn('border-radius', rules['QTextBrowser#Notice QScrollBar:vertical'])
        self.assertEqual(rules['QTextBrowser#Notice QScrollBar::handle:vertical']['background'], '#444444')

    def test_real_qt_scrollbar_geometry_and_colors_are_scoped_to_selected_area(self) -> None:
        """Installing Alice's fragment must not alter Bob's scrollbar dimensions or colors."""
        owner = QWidget()
        self.addCleanup(QCoreApplication.sendPostedEvents, None, QEvent.Type.DeferredDelete)
        self.addCleanup(owner.deleteLater)
        owner.resize(540, 180)
        alice = QScrollArea(owner)
        bob = QScrollArea(owner)
        for index, (area, name) in enumerate(((alice, 'Alice'), (bob, 'Bob'))):
            area.setObjectName(name)
            area.setGeometry(index * 260, 0, 250, 160)
            content = QWidget()
            content.resize(700, 500)
            area.setWidget(content)
        owner.show()
        self.app.processEvents()
        bob_geometry = (bob.verticalScrollBar().width(), bob.horizontalScrollBar().height())
        owner.setStyleSheet(qss.scrollbar_qss('QScrollArea#Alice', '#102030', track='#ff0000',
                                             handle='#0000ff', width=31, height=29, min_handle=8))
        self.app.processEvents()
        self.assertEqual((alice.verticalScrollBar().width(), alice.horizontalScrollBar().height()), (31, 29))
        self.assertEqual((bob.verticalScrollBar().width(), bob.horizontalScrollBar().height()), bob_geometry)
        image = alice.verticalScrollBar().grab().toImage()
        pixels = {image.pixelColor(x, y).name() for y in range(image.height()) for x in range(image.width())}
        self.assertIn(QColor('red').name(), pixels)
        self.assertIn(QColor('blue').name(), pixels)
        bob_image = bob.verticalScrollBar().grab().toImage()
        bob_pixels = {bob_image.pixelColor(x, y).name()
                      for y in range(bob_image.height()) for x in range(bob_image.width())}
        self.assertNotIn(QColor('red').name(), bob_pixels)
        self.assertNotIn(QColor('blue').name(), bob_pixels)


if __name__ == '__main__':
    unittest.main()
