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


class TestOnionProfileRouting(LocalTorRouterTestCase):
    """Keep independent onion accounts routed to their own HTTP servers."""

    # noinspection HttpUrlsUsage
    def test_route_each_onion_profile_to_its_own_local_server(self) -> None:
        """Require distinct published profiles to return their own server identities."""
        self.assertNotEqual(self.addresses[0], self.addresses[1])
        for address, expected in zip(self.addresses, (b'alice', b'bob'), strict=True):
            with self.subTest(address=address):
                response = self.session.get(f'http://{address}.onion/', timeout=HTTP_REQUEST_TIMEOUT_SECONDS)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.content, expected)


if __name__ == '__main__':
    unittest.main()
