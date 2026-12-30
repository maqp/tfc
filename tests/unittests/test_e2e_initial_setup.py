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
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from tests.end_to_end.common.statics import User
from tests.end_to_end.local_keys.initial_setup_steps import InitialSetupJourney


class TestE2EInitialSetup(unittest.TestCase):
    """Check how the E2E worker reports unsuccessful registration."""

    def test_registration_reports_the_endpoint_and_error_when_the_form_reopens(self) -> None:
        """Wait while registration runs and report a raw login error as soon as the form allows a retry."""
        shared  = self.enterContext(TemporaryDirectory())
        journey = InitialSetupJourney(User.Alice, Path(shared), time.monotonic() + 10)
        window  = Mock()
        journey.window = window

        for shell in (window.transmitter, window.receiver):
            page = shell._login_page
            shell._stack.currentWidget.return_value = page
            page._unlock_button.isEnabled.return_value = False
        self.assertFalse(journey.registration_complete())

        for endpoint, shell in (('Transmitter', window.transmitter), ('Receiver', window.receiver)):
            page = shell._login_page
            page._status.text.return_value = 'Could not write the login database'
            page._unlock_button.isEnabled.return_value = True
            with self.subTest(endpoint=endpoint), \
                    self.assertRaisesRegex(AssertionError, f'{endpoint} .*Could not write the login database'):
                journey.registration_complete()
            page._unlock_button.isEnabled.return_value = False
