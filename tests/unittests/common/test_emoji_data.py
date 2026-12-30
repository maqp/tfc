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

import unittest

from src.common.emoji_data import emoji_dict


class TestEmojiData(unittest.TestCase):
    """Keep catalog order, variant identities, and searchable labels intact."""

    def test_catalog_has_ordered_categories_and_unique_named_variants(self) -> None:
        """Require generic-first groups with unambiguous emoji keys and usable search text."""
        self.assertEqual(list(emoji_dict), ['Smileys & Emotion', 'People & Body', 'Animals & Nature',
                                           'Food & Drink', 'Travel & Places', 'Activities', 'Objects', 'Symbols', 'Flags'])
        seen: set[str] = set()
        for category, groups in emoji_dict.items():
            self.assertTrue(groups, category)
            for generic, variants in groups.items():
                with self.subTest(category=category, generic=generic):
                    self.assertEqual(next(iter(variants)), generic)
                    self.assertFalse(any('\U0001f3fb' <= character <= '\U0001f3ff' for character in generic))
                for emoji, metadata in variants.items():
                    with self.subTest(emoji=emoji):
                        self.assertTrue(emoji)
                        self.assertNotIn(emoji, seen)
                        seen.add(emoji)
                        self.assertIsInstance(metadata, tuple)
                        self.assertGreaterEqual(len(metadata), 2)
                        self.assertRegex(metadata[0], r'^[a-z0-9]+(?:_[a-z0-9]+)*$')
                        self.assertTrue(all(isinstance(value, str) and value for value in metadata))
                        self.assertEqual(emoji.encode('utf-32-be').decode('utf-32-be'), emoji)

    def test_heart_eyes_alias_keeps_the_official_label_and_search_keywords(self) -> None:
        """Keep the short internal name distinct from the descriptive Unicode label."""
        name, label, *keywords = emoji_dict['Smileys & Emotion']['😍']['😍']
        self.assertEqual(name, 'heart_eyes')
        self.assertEqual(label, 'smiling face with heart-eyes')
        for keyword in ('heart-eyes', 'love', 'romance'):
            self.assertIn(keyword, keywords)

    def test_skin_tones_and_mixed_tone_sequences_belong_to_their_generic_group(self) -> None:
        """Expose yellow first, followed by exact single and mixed skin tone choices."""
        thumbs = emoji_dict['People & Body']['👍']
        self.assertEqual(list(thumbs), ['👍', '👍🏻', '👍🏼', '👍🏽', '👍🏾', '👍🏿'])
        self.assertEqual(thumbs['👍🏽'][:2], ('thumbs_up_medium_skin_tone', 'thumbs up: medium skin tone'))
        self.assertIn('medium skin tone', thumbs['👍🏽'][2:])

        handshake = emoji_dict['People & Body']['🤝']
        self.assertEqual(next(iter(handshake)), '🤝')
        self.assertIn('🫱🏿‍🫲🏻', handshake)
        self.assertEqual(handshake['🫱🏿‍🫲🏻'][1], 'handshake: dark skin tone, light skin tone')
        self.assertIn('dark skin tone', handshake['🫱🏿‍🫲🏻'][2:])
        self.assertIn('light skin tone', handshake['🫱🏿‍🫲🏻'][2:])

    def test_flags_retain_tag_sequences_and_variation_selectors(self) -> None:
        """Preserve invisible code points that distinguish national and subdivision flags."""
        flags = emoji_dict['Flags']
        scotland = '🏴\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f'
        wales    = '🏴\U000e0067\U000e0062\U000e0077\U000e006c\U000e0073\U000e007f'
        for emoji, name, label in ((scotland, 'flag_scotland', 'flag: Scotland'),
                                   (wales, 'flag_wales', 'flag: Wales')):
            with self.subTest(name=name):
                self.assertEqual(list(flags[emoji]), [emoji])
                self.assertEqual(flags[emoji][emoji], (name, label, 'flag'))
                self.assertNotEqual(emoji, '🏴')
        self.assertIn('🇫🇮', flags)
        self.assertIn('🏳️‍🌈', flags)
        self.assertNotIn('🏳‍🌈', flags)


if __name__ == '__main__':
    unittest.main()
