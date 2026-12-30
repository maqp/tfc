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

---

Build reusable Qt stylesheet fragments from the shared GUI palette.
"""

from dataclasses import dataclass
from typing import Optional as O

from src.common.statics import SCROLL_BAR_GROOVE_STEP, SCROLL_BAR_HANDLE_STEP
from src.gui.common.theme.colors import (
    accent_palette,
    BG_0_CANVAS,
    BG_INPUT_FIELD,
    BUTTON_CARD,
    CARD_INPUT,
    scrollbar_colors,
    TEXT_BROWSER_BACKGROUND,
    TEXT_BROWSER_BORDER,
    TEXT_NORMAL,
    WHITE,
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(frozen=True, slots=True)
class ScrollbarSelectorGroups:
    """Selectors for each part and interaction state of a Qt scrollbar."""
    track   : str
    handle  : str
    hover   : str
    pressed : str
    lines   : str


def _selector_targets(selector : str,
                      suffix   : str,
                      ) -> str:
    """Return comma-joined selector targets with a child suffix."""
    targets = [part.strip() for part in selector.split(',') if part.strip()]
    return ',\n'.join(f'{target} {suffix}' for target in targets)


def transparent_label_qss(color       : O[str] = None,
                          *,
                          font_weight : O[int | str] = None,
                          ) -> str:
    """Return simple transparent QLabel QSS with optional foreground and weight."""
    declarations = ['background: transparent;']
    if color is not None:
        declarations.append(f'color: {color};')
    if font_weight is not None:
        declarations.append(f'font-weight: {font_weight};')
    return ' '.join(declarations)


def status_label_qss(color: O[str] = None) -> str:
    """Return QSS for status labels that inherit color unless one is provided."""
    return transparent_label_qss(color)


def settings_input_qss(selector         : str,
                       accent           : str,
                       accent_highlight : str,
                       ) -> str:
    """Style the editors shared by Transmitter Settings and Configure Data Diode."""
    return f'''
{selector} QComboBox,
{selector} QLineEdit,
{selector} QSpinBox,
{selector} QDoubleSpinBox {{
    background: {BUTTON_CARD};
    border: 1px solid transparent;
    border-radius: 6px;
    color: {TEXT_NORMAL};
    min-height: 34px;
    padding: 4px 30px 4px 10px;
    selection-background-color: {accent};
    selection-color: {WHITE};
}}
{selector} QComboBox:focus,
{selector} QLineEdit:focus,
{selector} QSpinBox:focus,
{selector} QDoubleSpinBox:focus {{
    border: 1px solid {accent_highlight};
}}
{selector} QComboBox::drop-down {{
    background: {BUTTON_CARD};
    border: 0;
    subcontrol-origin: padding;
    subcontrol-position: top right;
    width: 28px;
}}
{selector} QComboBox::down-arrow {{
    image: none;
    height: 0;
    width: 0;
}}
{selector} QComboBox QAbstractItemView {{
    background: {BUTTON_CARD};
    border: 1px solid {CARD_INPUT};
    color: {TEXT_NORMAL};
    outline: 0;
    selection-background-color: {accent};
    selection-color: {WHITE};
}}
{selector} QSpinBox::up-button,
{selector} QDoubleSpinBox::up-button {{
    background: {BUTTON_CARD};
    border: 0;
    subcontrol-origin: border;
    subcontrol-position: top right;
    width: 28px;
}}
{selector} QSpinBox::down-button,
{selector} QDoubleSpinBox::down-button {{
    background: {BUTTON_CARD};
    border: 0;
    subcontrol-origin: border;
    subcontrol-position: bottom right;
    width: 28px;
}}
{selector} QSpinBox::up-arrow,
{selector} QSpinBox::down-arrow,
{selector} QDoubleSpinBox::up-arrow,
{selector} QDoubleSpinBox::down-arrow {{
    image: none;
    height: 0;
    width: 0;
}}
''' + scrollbar_qss(f'{selector} QComboBox QAbstractItemView',
                    accent,
                    background   = BUTTON_CARD,
                    pressed      = accent_highlight,
                    border       = '0',
                    track_radius = 4,
                    orientations = ('vertical',))


def settings_time_input_qss(scope            : str,
                            accent           : str,
                            accent_highlight : str,
                            ) -> str:
    """Style time editors that draw the flat Settings step arrows."""
    editor = f'{scope} QTimeEdit'
    return f'''
{editor} {{
    background: {BUTTON_CARD};
    border: 1px solid transparent;
    border-radius: 6px;
    color: {TEXT_NORMAL};
    min-height: 28px;
    padding: 4px 30px 4px 10px;
    selection-background-color: {accent};
    selection-color: {WHITE};
}}
{editor}:focus {{
    border-color: {accent_highlight};
}}
{editor} QLineEdit {{
    background: transparent;
    border: 0;
    padding: 0;
    min-height: 0;
}}
{editor}::up-button {{
    background: {BUTTON_CARD};
    border: 0;
    border-top-right-radius: 6px;
    subcontrol-origin: padding;
    subcontrol-position: top right;
    width: 28px;
}}
{editor}::down-button {{
    background: {BUTTON_CARD};
    border: 0;
    border-bottom-right-radius: 6px;
    subcontrol-origin: padding;
    subcontrol-position: bottom right;
    width: 28px;
}}
{editor}::up-arrow,
{editor}::down-arrow {{
    image: none;
    width: 0;
    height: 0;
}}
'''


def scrollbar_qss(selector      : str,
                  accent_color  : O[str]          = None,
                  *,
                  background    : str             = BG_INPUT_FIELD,
                  groove_step   : float           = SCROLL_BAR_GROOVE_STEP,
                  handle_step   : float           = SCROLL_BAR_HANDLE_STEP,
                  track         : O[str]          = None,
                  handle        : O[str]          = None,
                  hover         : O[str]          = None,
                  pressed       : O[str]          = None,
                  border        : str             = 'none',
                  track_radius  : O[int]          = None,
                  border_radius : int             = 4,
                  width         : int             = 10,
                  height        : int             = 10,
                  min_handle    : int             = 24,
                  orientations  : tuple[str, ...] = ('vertical', 'horizontal'),
                  ) -> str:
    """Style scrollbars using shade steps from the surrounding background."""
    if track is None or handle is None:
        groove_color, handle_color = scrollbar_colors(background, groove_step=groove_step, handle_step=handle_step)

        track  = groove_color if track is None else track
        handle = handle_color if handle is None else handle

    # Resolve the accent-aware interaction colors.
    accent, accent_highlight, _accent_muted = accent_palette(accent_color)

    hover_color   = accent if hover is None else hover
    pressed_color = accent_highlight if pressed is None else pressed

    # Build the selector groups and optional size declarations.
    selectors = _scrollbar_selector_groups(selector, orientations)
    track_radius_qss = '' if track_radius is None else f'\n    border-radius: {track_radius}px;'
    size_rules = []
    handle_sizes = []
    if 'vertical' in orientations:
        size_rules.append(f'''
{_selector_targets(selector, 'QScrollBar:vertical')} {{
    width: {width}px;
}}
''')
        handle_sizes.append(f'\n    min-height: {min_handle}px;')
    if 'horizontal' in orientations:
        size_rules.append(f'''
{_selector_targets(selector, 'QScrollBar:horizontal')} {{
    height: {height}px;
}}
''')
        handle_sizes.append(f'\n    min-width: {min_handle}px;')
    size_qss = ''.join(size_rules)
    handle_size_qss = ''.join(handle_sizes)

    return f'''
{selectors.track} {{
    background: {track};
    border: {border};{track_radius_qss}
    margin: 0;
}}
{size_qss}
{selectors.handle} {{
    background: {handle};
    border-radius: {border_radius}px;{handle_size_qss}
}}
{selectors.hover} {{
    background: {hover_color};
}}
{selectors.pressed} {{
    background: {pressed_color};
}}
{selectors.lines} {{
    background: transparent;
    border: 0;
}}
'''


def _scrollbar_selector_groups(selector     : str,
                               orientations : tuple[str, ...],
                               ) -> ScrollbarSelectorGroups:
    """Build selector groups for the requested scrollbar orientations."""
    track_selectors   = []
    handle_selectors  = []
    hover_selectors   = []
    pressed_selectors = []
    line_selectors    = []

    for orientation in ('vertical', 'horizontal'):
        if orientation not in orientations:
            continue

        track_selectors.append(_selector_targets(selector, f'QScrollBar:{orientation}'))
        handle_selectors.append(_selector_targets(selector, f'QScrollBar::handle:{orientation}'))
        hover_selectors.append(_selector_targets(selector, f'QScrollBar::handle:{orientation}:hover'))
        pressed_selectors.append(_selector_targets(selector, f'QScrollBar::handle:{orientation}:pressed'))
        line_selectors.extend([
            _selector_targets(selector, f'QScrollBar::add-line:{orientation}'),
            _selector_targets(selector, f'QScrollBar::sub-line:{orientation}'),
            _selector_targets(selector, f'QScrollBar::add-page:{orientation}'),
            _selector_targets(selector, f'QScrollBar::sub-page:{orientation}'),
        ])

    return ScrollbarSelectorGroups(
        track   = ',\n'.join(track_selectors),
        handle  = ',\n'.join(handle_selectors),
        hover   = ',\n'.join(hover_selectors),
        pressed = ',\n'.join(pressed_selectors),
        lines   = ',\n'.join(line_selectors))


def scroll_area_transparent_qss(selector     : str,
                                accent_color : O[str] = None,
                                *,
                                background   : str    = BG_0_CANVAS,
                                track        : O[str] = None,
                                handle       : O[str] = None,
                                ) -> str:
    """Return transparent scroll-area QSS with accent-aware scrollbars."""
    scrollbars = scrollbar_qss(selector,
                               accent_color,
                               background = background,
                               track      = track,
                               handle     = handle)
    return f'''
{selector} {{
    background: transparent;
    border: 0;
}}
{selector} > QWidget,
{selector} > QWidget > QWidget {{
    background: transparent;
}}
{scrollbars}
'''


def text_browser_qss(selector             : str,
                     accent_color         : O[str] = None,
                     *,
                     background           : str    = TEXT_BROWSER_BACKGROUND,
                     border               : str    = f'1px solid {TEXT_BROWSER_BORDER}',
                     border_radius        : int    = 8,
                     color                : str    = TEXT_NORMAL,
                     padding              : int    = 12,
                     scrollbar_background : O[str] = None,
                     track                : O[str] = None,
                     track_radius         : O[int] = 5,
                     handle               : O[str] = None,
                     selection_background : O[str] = None,
                     ) -> str:
    """Return QTextBrowser surface and scrollbar QSS."""
    _accent, _accent_highlight, accent_muted = accent_palette(accent_color)
    selection = accent_muted if selection_background is None else selection_background
    scrollbar = scrollbar_qss(selector,
                              accent_color,
                              background   = background if scrollbar_background is None else scrollbar_background,
                              track        = track,
                              handle       = handle,
                              border       = '0',
                              track_radius = track_radius,
                              orientations = ('vertical',))
    return f'''
{selector} {{
    background: {background};
    border: {border};
    border-radius: {border_radius}px;
    color: {color};
    padding: {padding}px;
    selection-background-color: {selection};
    selection-color: {WHITE};
}}
{scrollbar}
'''
