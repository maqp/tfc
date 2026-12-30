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


from pathlib import Path

from src.common.statics import WinSelectHeader
from src.gui.common.theme.colors import STATUS_OFFLINE, STATUS_ONLINE, TEXT_CAUTION
from src.gui.common.theme.qss import status_label_qss


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

MANAGED_NOTICE_TEXT             = 'Receiver Program is managed from the Transmitter Program'
SYSTEM_LOG_TITLE                = 'System Log'
PSK_IMPORT_WARNING_PATH         = (Path(__file__).resolve().parents[1] / 'transmitter' / 'help' / 'help_articles' / 'key_exchanges/psk_import_printout.md')
LOCAL_KEY_CHUNK_LETTERS         = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ123'
LOCAL_KEY_CHUNK_SIZE            = 3
LOCAL_KEY_CHUNK_BOX_WIDTH       = 54
LOCAL_KEY_CHUNK_BACKGROUND_GRAY = 50
LOCAL_KEY_CHUNK_PLACEHOLDER     = '000'
MESSAGE_TEXT_BACKGROUND_GRAY    = 60
DEFAULT_MESSAGE_TEXT_CONTRAST   = 87
CONTACT_OFFLINE_COLOR           = STATUS_OFFLINE
CONTACT_ONLINE_COLOR            = STATUS_ONLINE
LOCAL_KEY_CLIPBOARD_ERROR       = 'Error: Clipboard had invalid local key protection key'
LOCAL_KEY_CHECKSUM_ERROR        = 'Checksum error - Check that the entered key is correct.'
WARNING_TEXT_COLOR              = TEXT_CAUTION
STATUS_STYLE                    = status_label_qss()
WARNING_STATUS_STYLE            = status_label_qss(WARNING_TEXT_COLOR)
WHOIS_NOTIFICATION_MARGIN       = 16
MESSAGE_PREVIEW_LENGTH          = 80
MESSAGE_PREVIEW_WIDTH           = 400

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                     GUI interaction / state transitions                   │
# └───────────────────────────────────────────────────────────────────────────┘

TRANSCRIPT_FOLLOW_BOTTOM_THRESHOLD = 0.9
WHOIS_NOTIFICATION_DURATION_MS     = 2500
WHOIS_NOTIFICATION_TICK_MS         = 100

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

SYSTEM_LOG_UID            = bytes(WinSelectHeader.SYSTEM_MESSAGES).hex()
RECEIVED_FILE_LINK_PREFIX = 'rx-received-file:'
