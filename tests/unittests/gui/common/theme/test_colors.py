"""Test palette conversion, contrast controls, and independent custom accents.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from src.gui.common.theme import colors


class TestColors(unittest.TestCase):
    """Check concrete color outputs rather than rebuilding their formulas in tests."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_rgb_preserves_channel_order_and_zero_padding(self) -> None:
        """Low channels and independent red/green/blue components retain exact CSS encoding."""
        for value, expected in (((0, 0, 0), '#000000'), ((255, 255, 255), '#ffffff'),
                                ((1, 16, 128), '#011080'), ((255, 0, 1), '#ff0001')):
            with self.subTest(value=value):
                self.assertEqual(colors.rgb(value), expected)

    def test_hex_conversion_accepts_case_and_optional_hash(self) -> None:
        """Six-digit hex colors map to the same independent color channels."""
        for value in ('#011080', '011080', '#A0B1C2', 'a0b1c2'):
            with self.subTest(value=value):
                expected = (1, 16, 128) if '011080' in value else (160, 177, 194)
                self.assertEqual(colors.hex_to_rgb(value), expected)

    def test_hex_color_accepts_surrounding_whitespace_and_repeated_hashes(self) -> None:
        """Return valid hex colors in lowercase with a single leading hash."""
        for value in ('#A0B1C2', 'a0b1c2', '  #A0b1C2\n', '###A0B1C2'):
            with self.subTest(value=value):
                self.assertEqual(colors.parse_hex_color(value), '#a0b1c2')

    def test_invalid_external_accents_return_the_supplied_default(self) -> None:
        """Unsupported types, incomplete colors, and stylesheet text cannot become an accent."""
        for value in (None, 123, [], {}, '', '#abc', '#1234567', '#zz0000', 'red',
                      '#12 456', '#123456; background: red', '#１２３４５６'):
            with self.subTest(value=value):
                self.assertIsNone(colors.parse_hex_color(value))
                self.assertEqual(colors.parse_hex_color(value, '#102030'), '#102030')

    def test_mix_clamps_ratio_and_rounds_independent_channels(self) -> None:
        """Interpolation stays bounded by the two colors, including fractional channel rounding."""
        for ratio, expected in ((-1.0, '#102030'), (0.0, '#102030'), (0.5, '#686058'),
                                 (1.0, '#c0a080'), (2.0, '#c0a080')):
            with self.subTest(ratio=ratio):
                self.assertEqual(colors.mix_color('#102030', '#c0a080', ratio), expected)
        self.assertEqual(colors.mix_color('#010101', '#020202', 0.5), '#020202')

    def test_contrast_accepts_hex_or_rgb_and_clamps_slider_limits(self) -> None:
        """Zero contrast matches the actual background; maximum contrast is white."""
        for background in ('#102030', (16, 32, 48)):
            for slider, expected in ((-50, '#102030'), (0, '#102030'), (50, '#889098'),
                                     (100, '#ffffff'), (150, '#ffffff')):
                with self.subTest(background=background, slider=slider):
                    self.assertEqual(colors.contrast_color(slider, background), expected)

    def test_grayscale_contrast_tracks_its_own_background_shade(self) -> None:
        """Gray surfaces use the same endpoints without inheriting another surface's background."""
        for slider, expected in ((-1, '#404040'), (0, '#404040'), (50, '#a0a0a0'),
                                 (100, '#ffffff'), (101, '#ffffff')):
            with self.subTest(slider=slider):
                self.assertEqual(colors.grayscale_contrast_color(slider, 64), expected)
        self.assertEqual(colors.grayscale_contrast_color(0, 32), '#202020')

    def test_scrollbar_colors_shade_both_steps_from_the_same_background(self) -> None:
        """Move the groove and handle in the requested direction using the original channels."""
        for lighter, expected in ((True, ('#183048', '#1c3854')), (False, ('#081018', '#04080c'))):
            with self.subTest(lighter=lighter):
                shades = colors.scrollbar_colors(' #102030 ', groove_step=0.5, handle_step=0.25, lighter=lighter)
                self.assertEqual(shades, expected)

    def test_scrollbar_colors_clamp_channels_at_the_color_limits(self) -> None:
        """Keep both shades representable when successive steps exceed a channel limit."""
        self.assertEqual(colors.scrollbar_colors('#f08010', groove_step=1, handle_step=1), ('#ffff20', '#ffff30'))
        self.assertEqual(colors.scrollbar_colors('#f08010', groove_step=0.5, handle_step=1, lighter=False),
                         ('#784008', '#000000'))

    def test_scrollbar_colors_require_a_six_digit_hex_background(self) -> None:
        """Reject backgrounds that cannot supply three RGB channels."""
        with self.assertRaisesRegex(ValueError, 'six-digit RGB hex color'):
            colors.scrollbar_colors('#abc')

    def test_scrollbar_colors_reject_out_of_range_shade_steps(self) -> None:
        """Require each shade step to be a ratio between zero and one."""
        for groove, handle in ((-0.1, 0.5), (1.1, 0.5), (0.5, -0.1), (0.5, 1.1)):
            with self.subTest(groove=groove, handle=handle):
                with self.assertRaisesRegex(ValueError, 'Shade steps must be between 0 and 1'):
                    colors.scrollbar_colors('#102030', groove_step=groove, handle_step=handle)

    def test_default_palette_is_stable_for_missing_invalid_and_valid_accents(self) -> None:
        """The standard palette keeps its established highlight/muted values rather than being regenerated."""
        for accent in (None, '', 'invalid', '#15ad99', '15AD99', '  #15AD99  '):
            with self.subTest(accent=accent):
                self.assertEqual(colors.accent_palette(accent), ('#15ad99', '#7aded1', '#0e8071'))

    def test_custom_palettes_remain_independent_and_do_not_recolor_security_states(self) -> None:
        """Generating another accent must not mutate earlier palettes or danger/trust indicators."""
        security_colors = (colors.DANGER, colors.TEXT_CAUTION, colors.TRUST_COMPROMISED,
                           colors.TRUST_TOFU, colors.TRUST_FACE_TO_FACE)
        first = colors.accent_palette('#102030')
        second = colors.accent_palette('#a0b0c0')
        self.assertEqual(first, ('#102030', '#868d94', '#0c1723'))
        self.assertEqual(second, ('#a0b0c0', '#c6ced5', '#737f8a'))
        self.assertEqual(colors.accent_palette('#102030'), first)
        self.assertNotEqual(first, second)
        self.assertEqual((colors.DANGER, colors.TEXT_CAUTION, colors.TRUST_COMPROMISED,
                          colors.TRUST_TOFU, colors.TRUST_FACE_TO_FACE), security_colors)


if __name__ == '__main__':
    unittest.main()
