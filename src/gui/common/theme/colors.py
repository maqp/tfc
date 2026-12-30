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

Define the shared GUI palette and color conversion helpers.
"""

from typing import cast, Optional as O, TypeAlias

from src.common.statics import SCROLL_BAR_GROOVE_STEP, SCROLL_BAR_HANDLE_STEP


RGBColor: TypeAlias = tuple[int, int, int]


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘


def rgb(rgb_value: RGBColor) -> str:
    """Return CSS hex color for an RGB tuple."""
    red, green, blue = rgb_value
    return f'#{red:02x}{green:02x}{blue:02x}'


def hex_to_rgb(color: str) -> RGBColor:
    """Return RGB tuple for a CSS hex color."""
    hex_color = color.lstrip('#')
    return (int(hex_color[0:2], 16),
            int(hex_color[2:4], 16),
            int(hex_color[4:6], 16))


def parse_hex_color(color   : object,
                    default : O[str] = None,
                    ) -> O[str]:
    """Return a lowercase #rrggbb color or the default for invalid input."""
    if not isinstance(color, str):
        return default

    hex_color = color.strip().lstrip('#')
    if len(hex_color) != 6 or any(character not in '0123456789abcdefABCDEF' for character in hex_color):
        return default

    return f'#{hex_color.lower()}'


def mix_color(color  : str,
              target : str,
              ratio  : float,
              ) -> str:
    """Mix color toward target by ratio."""
    color_rgb  = hex_to_rgb(color)
    target_rgb = hex_to_rgb(target)

    clamped_ratio = min(max(ratio, 0.0), 1.0)

    red   = _mix_channel(color_rgb[0], target_rgb[0], clamped_ratio)
    green = _mix_channel(color_rgb[1], target_rgb[1], clamped_ratio)
    blue  = _mix_channel(color_rgb[2], target_rgb[2], clamped_ratio)
    return rgb((red, green, blue))


def _mix_channel(color_channel  : int,
                 target_channel : int,
                 ratio          : float,
                 ) -> int:
    """Move one RGB channel toward its target by the given ratio."""
    return round(color_channel + (target_channel - color_channel) * ratio)


def contrast_color(slider_value     : int,
                   background_color : str | RGBColor,
                   ) -> str:
    """Return a color between the given background color and white."""
    clamped_value = min(max(slider_value, 0), 100)
    if isinstance(background_color, str):
        background_rgb = hex_to_rgb(background_color)
    else:
        background_rgb = background_color

    red, green, blue = background_rgb
    return rgb((red   + round((255 - red)   * clamped_value / 100),
                green + round((255 - green) * clamped_value / 100),
                blue  + round((255 - blue)  * clamped_value / 100)))


def grayscale_contrast_color(slider_value: int, background_gray: int) -> str:
    """Return a grayscale color between the background shade and white."""
    clamped_value = min(max(slider_value, 0), 100)
    shade         = background_gray + round((255 - background_gray) * clamped_value / 100)
    return rgb((shade, shade, shade))


def scrollbar_colors(background  : str,
                     *,
                     groove_step : float = SCROLL_BAR_GROOVE_STEP,
                     handle_step : float = SCROLL_BAR_HANDLE_STEP,
                     lighter     : bool  = True,
                     ) -> tuple[str, str]:
    """Return the groove and handle colors as successive steps from the surface.

    Measure both steps against the original RGB channels so equal ratios give
    equal jumps, up to the channel limits.
    """
    background_hex = parse_hex_color(background)
    if background_hex is None:
        raise ValueError('Background must be a six-digit RGB hex color.')
    if not (0 <= groove_step <= 1 and 0 <= handle_step <= 1):
        raise ValueError('Shade steps must be between 0 and 1.')

    direction = 1 if lighter else -1
    groove_channels: list[int] = []
    handle_channels: list[int] = []
    for channel in hex_to_rgb(background_hex):
        groove = channel + direction * round(channel * groove_step)
        handle = groove  + direction * round(channel * handle_step)
        groove_channels.append(min(255, max(0, groove)))
        handle_channels.append(min(255, max(0, handle)))

    groove_red, groove_green, groove_blue = groove_channels
    handle_red, handle_green, handle_blue = handle_channels
    return rgb((groove_red, groove_green, groove_blue)), rgb((handle_red, handle_green, handle_blue))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Surface and Border Colors                         │
# └───────────────────────────────────────────────────────────────────────────┘


DARK  = rgb((0,     0,   0))
LIGHT = rgb((230, 230, 230))
WHITE = rgb((255, 255, 255))

BG_0_CANVAS = rgb((30, 30, 30))
BG_1_CARDS  = rgb((40, 40, 40))
BG_1_PANEL  = rgb((40, 40, 40))
BG_2_RAISED = rgb((50, 50, 50))

BG_CODE_FIELD = rgb((29, 29, 29))
BG_INSET      = rgb((32, 32, 32))

BG_INPUT_DARK   = rgb((43, 43, 43))
BG_DIALOG_INPUT = rgb((44, 44, 44))
BG_NESTED_PANEL = rgb((48, 48, 48))
BG_INPUT_FIELD  = rgb((60, 60, 60))

ACCESS_CONTROL_STRIPE_BACKGROUND = rgb((54, 54, 54))

FINGERPRINT_CARD_BACKGROUND = rgb((52, 52, 52))
POPOVER_BACKGROUND = rgb((53, 53, 53))

HELP_BUTTON_BACKGROUND  = rgb((56, 56, 56))
HELP_CODE_BACKGROUND    = rgb((60, 60, 60))
HELP_SECTION_BACKGROUND = rgb((61, 61, 61))
HELP_IMAGE_MARGIN       = (96, 96, 96, 153)

POPOVER_BACKGROUND_RAISED = rgb((63, 63, 63))
AUTHENTICATION_BACKGROUND = rgb((69, 69, 69))

CONTROL_BACKGROUND = rgb((74, 74, 74))
CONTROL_HOVER      = rgb((77, 77, 77))
CONTROL_PRESSED    = rgb((86, 86, 86))

DISABLED_BACKGROUND    = rgb((85, 85, 85))
PLACEHOLDER_BACKGROUND = rgb((88, 88, 88))

BUTTON_CANVAS    = rgb((60, 60, 60))
BUTTON_DROP_MENU = POPOVER_BACKGROUND
BUTTON_CARD      = rgb((80, 80, 80))
CARD_INLINE      = rgb((60, 60, 60))
ZEBRA_DARK       = rgb((60, 60, 60))
ZEBRA_LIGHT      = rgb((70, 70, 70))

COLOR_SWATCH_BORDER = rgb((31, 31, 31))
CARD_OUTLINE = rgb((45, 45, 45))

KEY_CARD_BORDER       = rgb((51, 51, 51))
KEY_CARD_INNER_BORDER = rgb((58, 58, 58))

TEXT_BROWSER_BORDER = rgb((72, 72, 72))
CONTROL_BORDER      = rgb((98, 98, 98))

CARD_INPUT       = rgb((110, 110, 110))
SCROLL_BAR_TRACK = rgb((90,   90,  90))

SCROLL_BAR_DARK_TRACK  = rgb((36,   36,  36))
SCROLL_BAR_DARK_HANDLE = rgb((95,   95,  95))

TEXT_BROWSER_BACKGROUND = rgb((41, 41, 41))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Text and State Colors                           │
# └───────────────────────────────────────────────────────────────────────────┘


TEXT_NORMAL    = LIGHT
TEXT_HEADER    = rgb((210, 210, 210))
TEXT_DROP_MENU = rgb((200, 200, 200))
TEXT_SECONDARY = rgb((184, 184, 184))
TEXT_DISABLED  = rgb((168, 168, 168))

LOCAL_KEY_GUIDE_COLOR = mix_color(WHITE, DARK, 0.15)
TEXT_CIRCUIT_MUTED    = rgb((146, 146, 146))
PROGRAM_ROLE_COLOR    = rgb((135, 135, 135))
TEXT_MUTED            = rgb((120, 120, 120))

LOCAL_KEY_SEPARATOR_COLOR = mix_color(LOCAL_KEY_GUIDE_COLOR, DARK, 0.75)

HELP_SOURCE_COMPUTER      = rgb((90, 170, 255))
HELP_NETWORKED_COMPUTER   = rgb((255, 100, 100))
HELP_DESTINATION_COMPUTER = rgb((255, 221, 87))
HELP_LOCAL_KEY            = rgb((85, 200, 120))
HELP_PROTECTION_KEY       = rgb((190, 140, 255))

TEXT_ERROR   = rgb((255,   0,   0))
TEXT_DANGER  = rgb((201,  60,  50))
TEXT_CAUTION = rgb((255, 133,  64))
TEXT_NEW     = rgb((6,   196,  25))

HELP_NOTE      = HELP_SOURCE_COMPUTER
HELP_TIP       = rgb((50, 205, 50))
HELP_IMPORTANT = HELP_PROTECTION_KEY
HELP_WARNING   = TEXT_CAUTION
HELP_CAUTION   = HELP_NETWORKED_COMPUTER

ACCESS_CONTROL_LOW_RISK      = TEXT_DISABLED
ACCESS_CONTROL_MODERATE_RISK = rgb((244, 207,  86))
ACCESS_CONTROL_HIGH_RISK     = rgb((255, 156,  78))
ACCESS_CONTROL_SEVERE_RISK   = rgb((255, 157, 153))
ACCESS_CONTROL_CRITICAL_RISK = rgb((219,  96,  96))

POSITIVE           = rgb((22, 133,  63))
POSITIVE_HIGHLIGHT = rgb((85, 200, 120))

DANGER           = rgb((190, 35, 35))
DANGER_HIGHLIGHT = rgb((225, 70, 70))
DANGER_PRESSED   = rgb((150, 25, 25))

STATUS_ONLINE       = TEXT_NEW
STATUS_OFFLINE      = TEXT_DANGER
STATUS_ONLINE_SOFT  = POSITIVE_HIGHLIGHT
STATUS_OFFLINE_SOFT = rgb((220, 98, 98))

CIRCUIT_RAIL = rgb((116, 121, 132))

PRINT_TEXT       = rgb((17,  17,  17))
PRINT_TEXT_MUTED = rgb((119, 119, 119))

TRUST_COMPROMISED = rgb((255,  77, 79))

TRUST_TOFU    = rgb((255, 107, 61))
TRUST_LEVEL_1 = TEXT_CAUTION
TRUST_LEVEL_2 = rgb((255, 163, 64))
TRUST_LEVEL_3 = rgb((255, 194, 71))
TRUST_LEVEL_4 = rgb((255, 221, 87))
TRUST_LEVEL_5 = rgb((244, 233, 92))
TRUST_LEVEL_6 = rgb((213, 233, 93))
TRUST_LEVEL_7 = rgb((180, 223, 91))
TRUST_LEVEL_8 = rgb((143, 213, 106))
TRUST_LEVEL_9 = rgb((104, 204, 120))

TRUST_FACE_TO_FACE = rgb((63, 195, 129))


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                               Accent Palette                              │
# └───────────────────────────────────────────────────────────────────────────┘


ACCENT = rgb((21,  173, 153))

ACCENT_HIGHLIGHT = rgb((122, 222, 209))
ACCENT_MUTED     = rgb((14,  128, 113))

# Use a dedicated keyboard focus color for documentation screenshots.
USE_DOCS_HIGHLIGHT   = False
DOCS_HIGHLIGHT_COLOR = '#953bbc'


def accent_palette(accent_color: O[str] = None) -> tuple[str, str, str]:
    """Return accent, highlighted accent, and muted accent colors."""
    # The given fallback guarantees a color string.
    accent = cast(str, parse_hex_color(accent_color, ACCENT))
    if accent == ACCENT:
        return ACCENT, ACCENT_HIGHLIGHT, ACCENT_MUTED

    return accent, mix_color(accent, LIGHT, 0.55), mix_color(accent, DARK, 0.28)
