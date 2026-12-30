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

import math
import unittest

from unittest import mock
from unittest.mock import MagicMock

from src.common.crypto.password import Password
from src.common.statics import Argon2Literals


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                 Passwords                                 │
# └───────────────────────────────────────────────────────────────────────────┘

class TestPassword(unittest.TestCase):
    """Test explicit and cryptographically generated password values."""

    def test_explicit_password_preserves_text_bytes_and_strength(self) -> None:
        """Expose caller-provided password data without changing its encoding."""
        password = Password('correct horse N{SNOWMAN}', bit_strength=137)

        self.assertEqual(password.password,     'correct horse N{SNOWMAN}')
        self.assertEqual(password.to_bytes(),   'correct horse N{SNOWMAN}'.encode())
        self.assertEqual(password.bit_strength, 137)

    def test_strength_is_unavailable_for_a_password_that_was_not_generated(self) -> None:
        """Do not imply an entropy estimate for arbitrary caller-provided text."""
        with self.assertRaises(SystemExit):
            _ = Password('chosen by a user').bit_strength

    @mock.patch('src.common.crypto.password.eff_wordlist', ('able', 'baker', 'cable', 'delta', 'eagle', 'fable', 'gable', 'habit'))
    @mock.patch('src.common.crypto.password.random.SystemRandom')
    def test_generate_uses_uniform_system_random_words_and_reports_entropy(self,
                                                                           mock_system_random: MagicMock,
                                                                           ) -> None:
        """Draw enough EFF words to satisfy the configured minimum bit strength."""
        wordlist = ('able', 'baker', 'cable', 'delta', 'eagle', 'fable', 'gable', 'habit')
        rng      = mock_system_random.return_value
        rng.choice.side_effect = lambda choices: choices[0]

        password = Password.generate()

        expected_word_count = math.ceil(Argon2Literals.PASSWORD_MIN_BIT_STRENGTH / math.log2(len(wordlist)))
        expected_strength   = math.floor(math.log2(len(wordlist) ** expected_word_count))

        self.assertIsInstance(password, Password)
        self.assertEqual(password.password,     ' '.join(['able'] * expected_word_count))
        self.assertEqual(password.bit_strength, expected_strength)
        self.assertGreaterEqual(password.bit_strength, Argon2Literals.PASSWORD_MIN_BIT_STRENGTH)
        self.assertEqual(rng.choice.call_count, expected_word_count)
        rng.choice.assert_called_with(wordlist)


if __name__ == '__main__':
    unittest.main()
