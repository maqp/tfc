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

from src.backend.relay.gui_events import queue_relay_gui_status
from src.common.exceptions import SoftError
from src.common.statics import TFCSettingKey
from src.common.types_custom import BoolRequireResends, IntAutoreplayTimes, IntSerialBaudrate, IntSerialErrorCorrection

if TYPE_CHECKING:
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RelayQueue
    from src.datagrams.tx_rp.command.change_setting import DatagramRelayChangeSetting, DatagramRelayRuntimeSettings


def queue_relay_status_message(queues  : 'RelayQueue',
                               message : str
                               ) -> None:
    """Queue Relay setting status message for bundled printing."""
    queues.relay_status_messages.put(message)
    queue_relay_gui_status(queues, message)


def change_ec_ratio(gateway  : 'Gateway',
                    queues   : 'RelayQueue',
                    datagram : 'DatagramRelayChangeSetting'
                    ) -> None:
    """Change Relay Program's Reed-Solomon error correction ratio."""
    value = datagram.integer_value

    queue_relay_status_message(queues, 'Error correction ratio will change on restart.')

    gateway.settings.serial_error_correction = IntSerialErrorCorrection(value)
    gateway.settings.store_settings()


def change_baudrate(gateway  : 'Gateway',
                    queues   : 'RelayQueue',
                    datagram : 'DatagramRelayChangeSetting'
                    ) -> None:
    """Change Relay Program's serial interface baud rate setting."""
    value = datagram.integer_value

    queue_relay_status_message(queues, 'Baud rate will change on restart.')

    gateway.settings.serial_baudrate = IntSerialBaudrate(value)
    gateway.settings.store_settings()


def change_contact_requests(queues   : 'RelayQueue',
                            datagram : 'DatagramRelayChangeSetting'
                            ) -> None:
    """Control whether contact requests are accepted."""
    allow_contact_requests = datagram.boolean_value

    state = 'enabled' if allow_contact_requests else 'disabled'
    queue_relay_status_message(queues, f'Contact requests have been {state}.')
    queues.from_rec_to_crm_accept_requests_setting.put(allow_contact_requests)


def change_require_resends(gateway  : 'Gateway',
                           queues   : 'RelayQueue',
                           datagram : 'DatagramRelayChangeSetting'
                           ) -> None:
    """Control whether Relay tracks missing gateway packets."""
    require_resends = BoolRequireResends(datagram.boolean_value)
    save_require_resends(gateway, require_resends)

    state = 'enabled' if require_resends else 'disabled'
    queue_relay_status_message(queues, f'Resend tracking has been {state}.')
    queues.from_gwr_to_rpe_relay_runtime_settings.put((TFCSettingKey.REQUIRE_RESENDS, require_resends))
    queues.relay_runtime_settings_to_dst         .put((TFCSettingKey.REQUIRE_RESENDS, require_resends))


def change_autoreplay_times(queues   : 'RelayQueue',
                            datagram : 'DatagramRelayChangeSetting'
                            ) -> None:
    """Control how many times Relay retransmits every sent packet."""
    value = IntAutoreplayTimes(datagram.integer_value)

    queue_relay_status_message(queues, f'Relay autoreplay count set to {value}.')
    queues.serial_replay_count.value = int(value)
    queues.relay_runtime_settings_to_dst.put((TFCSettingKey.AUTOREPLAY_TIMES, value))


def change_runtime_settings(gateway  : 'Gateway',
                            queues   : 'RelayQueue',
                            datagram : 'DatagramRelayRuntimeSettings',
                            ) -> None:
    """Apply an atomic Transmitter bootstrap snapshot of Relay runtime settings."""
    allow_contact_requests = datagram.allow_contact_requests
    require_resends        = BoolRequireResends(datagram.require_resends)
    autoreplay_times       = IntAutoreplayTimes(datagram.autoreplay_times)

    save_require_resends(gateway, require_resends)
    queues.serial_replay_count.value = int(autoreplay_times)

    queues.from_rec_to_crm_accept_requests_setting.put(allow_contact_requests)
    queues.from_gwr_to_rpe_relay_runtime_settings .put((TFCSettingKey.REQUIRE_RESENDS,  require_resends))
    queues.relay_runtime_settings_to_dst          .put((TFCSettingKey.REQUIRE_RESENDS,  require_resends))
    queues.relay_runtime_settings_to_dst          .put((TFCSettingKey.AUTOREPLAY_TIMES, autoreplay_times))

    contact_state = 'enabled' if allow_contact_requests else 'disabled'
    resend_state  = 'enabled' if require_resends        else 'disabled'

    queue_relay_status_message(queues, f'Contact requests have been {contact_state}.')
    queue_relay_status_message(queues, f'Resend tracking has been {resend_state}.')
    queue_relay_status_message(queues, f'Relay autoreplay count set to {autoreplay_times}.')


def save_require_resends(gateway: 'Gateway', value: BoolRequireResends) -> None:
    """Save the Relay policy before announcing it or handing it to workers."""
    try:
        gateway.settings.set_require_resends(value)
    except (OSError, ValueError) as error:
        raise SoftError(f'Could not save Require resends: {error}', output=False) from error


def change_interface_notification(gateway  : 'Gateway',
                                  datagram : 'DatagramRelayChangeSetting',
                                  ) -> None:
    """Apply Source's validated interface-warning policy to all Relay workers."""
    if datagram.setting_key == TFCSettingKey.DEAD_INTERFACE_NOTIFICATION_DELAY_S:
        gateway.dead_interface_notification_delay_s.value = datagram.integer_value
    else:
        gateway.dead_interface_packet_thld.value = datagram.integer_value
