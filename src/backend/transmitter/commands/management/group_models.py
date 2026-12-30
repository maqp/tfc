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

from src.common.entities.group import Group
from src.common.types_custom import IntOrderNo, IntOrderNoPinned


@dataclass(frozen=True, slots=True)
class GroupDisplay:
    """Presentation-neutral summary of one Transmitter group."""
    name                 : str
    group_id             : str
    member_addresses     : tuple[str, ...]
    log_messages         : bool
    notifications        : bool
    order_no             : IntOrderNo       = IntOrderNo(0)
    order_no_pinned      : IntOrderNoPinned = IntOrderNoPinned(0)
    show_message_preview : bool             = False


def group_display_from_group(group: Group) -> GroupDisplay:
    """Build an immutable summary of the stored group."""
    return GroupDisplay(name                 = group.group_name.value,
                        group_id             = group.group_id.hr_value,
                        member_addresses     = tuple(member.onion_address for member in group),
                        log_messages         = bool(group.log_messages),
                        notifications        = bool(group.notifications),
                        show_message_preview = bool(group.show_message_preview),
                        order_no             = group.order_no,
                        order_no_pinned      = group.order_no_pinned)
