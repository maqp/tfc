#!/usr/bin/env bash

# TFC - Onion-routed, endpoint secure messaging system
# Copyright (C) 2013-2027  Markus Ottela
#
# This file is part of TFC.
#
# TFC is free software: you can redistribute it and/or modify it under the terms
# of the GNU General Public License as published by the Free Software Foundation,
# either version 3 of the License, or (at your option) any later version.
#
# TFC is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
# without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
# PURPOSE. See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with TFC. If not, see <https://www.gnu.org/licenses/>.

cd /opt/tfc || exit 1

# The installed service path selects the trusted Source link's larger record cap.
service_name=$(basename -- "$0")
if [[ "$service_name" == tfc.SourceNetworker ]]; then
    exec /opt/tfc/venv/bin/python3 -m qubes.writer --source 1>/dev/null 2>/dev/null
else
    exec /opt/tfc/venv/bin/python3 -m qubes.writer 1>/dev/null 2>/dev/null
fi
