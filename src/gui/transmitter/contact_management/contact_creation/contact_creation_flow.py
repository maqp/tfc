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

from dataclasses import dataclass
from typing import Optional as O

from PySide6.QtWidgets import QWidget

from src.backend.transmitter.key_exchanges.hybrid_key_models import MLKEM1024X448PublicKeyDisplay
from src.common.statics import KexMethod
from src.gui.common.theme.colors import ACCENT
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_creation.add_contact_dialog import AddContactDialog


@dataclass(frozen=True, slots=True)
class ContactCreationFlow:
    """Restore add-contact UI state and launch the selected key-exchange flow."""
    initial_address  : str = ''
    initial_nick     : str = ''
    initial_kex_type : str = KexMethod.MLKEM1024_X448

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def create_dialog(self,
                      parent         : QWidget,
                      backend        : TransmitterBackend,
                      accent_color   : str    = ACCENT,
                      profile_id_hex : O[str] = None,
                      ) -> AddContactDialog:
        """Create the embedded add-contact dialog."""
        return AddContactDialog(parent,
                                backend,
                                initial_address  = self.initial_address,
                                initial_nick     = self.initial_nick,
                                initial_kex_type = self.initial_kex_type,
                                accent_color     = accent_color,
                                profile_id_hex   = profile_id_hex)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def uses_psk(dialog: AddContactDialog) -> bool:
        """Return True when the dialog should continue into the PSK flow."""
        return dialog.kex_type == KexMethod.PSK

    @staticmethod
    def begin_public_key_exchange(backend: TransmitterBackend,
                                  dialog : AddContactDialog,
                                  ) -> MLKEM1024X448PublicKeyDisplay:
        """Start backend-side public-key contact creation."""
        return backend.begin_mlkem1024x448_contact_add(dialog.address, dialog.nick, dialog.kex_type)
