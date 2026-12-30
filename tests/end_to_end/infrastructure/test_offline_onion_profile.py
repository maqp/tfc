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

from tests.end_to_end.common.e2e_settings import HTTP_REQUEST_TIMEOUT_SECONDS
from tests.end_to_end.infrastructure.local_tor_router_fixture import LocalTorRouterTestCase


class TestOfflineOnionProfile(LocalTorRouterTestCase):
    """Withdraw one onion profile without taking the other published profile offline."""

    # noinspection HttpUrlsUsage
    def test_take_one_local_onion_profile_offline_without_affecting_other_profiles(self) -> None:
        """Return unavailable for the withdrawn account and retain the other server's identity."""
        for address, expected in zip(self.addresses, (b'alice', b'bob'), strict=True):
            response = self.session.get(f'http://{address}.onion/', timeout=HTTP_REQUEST_TIMEOUT_SECONDS)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.content, expected)

        self.manager.take_offline(self.addresses[0])
        offline = self.session.get(f'http://{self.addresses[0]}.onion/', timeout=HTTP_REQUEST_TIMEOUT_SECONDS)
        self.assertEqual(offline.status_code, 503)
        online = self.session.get(f'http://{self.addresses[1]}.onion/', timeout=HTTP_REQUEST_TIMEOUT_SECONDS)
        self.assertEqual(online.status_code, 200)
        self.assertEqual(online.content, b'bob')


if __name__ == '__main__':
    unittest.main()
