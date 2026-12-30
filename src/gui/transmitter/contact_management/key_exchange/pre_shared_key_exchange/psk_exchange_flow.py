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

from PySide6.QtWidgets import QDialog, QWidget

from src.gui.common.theme.colors import ACCENT
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_disclaimer import PSKDisclaimerDialog
from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange.psk_setup import PSKKeyExchangeDialog
from src.gui.transmitter.statics import ADD_CONTACT_PLACEHOLDER_TITLE


@dataclass(frozen=True, slots=True)
class PSKExchangeFlow:
    """Owns PSK disclaimer, setup, export, and Receiver confirmation screens."""
    address      : str
    nick         : str
    entered_nick : str = ''

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     Bound contact and presentation                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def placeholder_title(self) -> str:
        """Return the temporary recipient-list title for this PSK flow."""
        return self.nick or ADD_CONTACT_PLACEHOLDER_TITLE

    @staticmethod
    def create_disclaimer(parent       : QWidget,
                          accent_color : str = ACCENT,
                          ) -> PSKDisclaimerDialog:
        """Create the PSK disclaimer screen."""
        return PSKDisclaimerDialog(parent, accent_color)

    def create_setup(self,
                     parent  : QWidget,
                     backend : TransmitterBackend,
                     ) -> PSKKeyExchangeDialog:
        """Create the PSK setup and delivery screen."""
        return PSKKeyExchangeDialog(parent, backend, self.address, self.nick)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                      Confirmed recipient selection                        │
    # └───────────────────────────────────────────────────────────────────────────┘

    @staticmethod
    def selected_address_after_finish(dialog: PSKKeyExchangeDialog) -> str:
        """Return the address to select after the PSK flow closes."""
        return dialog.contact_address if dialog.result() == QDialog.DialogCode.Accepted else ''
