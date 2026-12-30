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

from typing import TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.gui.receiver.backend_and_state.display_models import ReceiverProfileDisplay

if TYPE_CHECKING:
    from src.database.db_profiles import ProfileDirectory


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

class ReceiverProfileCatalog:
    """Expose the profile rows Receiver can display."""

    profiles: 'ProfileDirectory'

    def select_profile_from_transmitter(self, profile_id_bytes: bytes) -> None:
        """Apply one authenticated, process-local GUI profile selection."""
        self.profiles.select_profile(OnionPublicKeyProfile(Ed25519PublicKey.from_public_bytes(bytes(profile_id_bytes))))

    def list_profiles(self) -> list[ReceiverProfileDisplay]:
        """Return trusted names/accounts plus untrusted Relay-observed state."""
        active  = self.profiles.active_profile_pub_key
        ordered = sorted(self.profiles,
                         key=lambda profile: (profile.order_no_pinned == 0, profile.order_no_pinned or profile.order_no))
        return [ReceiverProfileDisplay(
                    profile_pub_key   = profile.profile_pub_key.public_bytes_raw.hex(),
                    name              = profile.name,
                    onion_address     = profile.onion_address,
                    truncated_address = f'U:{profile.profile_pub_key.short_address}',
                    active            = profile.profile_pub_key == active,
                    observed_online   = self.profiles.observed_status(profile.profile_pub_key),
                    unread_count      = 0,
                    order_no_pinned   = profile.order_no_pinned)
                for profile in ordered]
