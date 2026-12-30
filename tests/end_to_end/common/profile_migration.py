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

import json

from typing import Optional as O

from tests.end_to_end.common.actions import run_action
from tests.end_to_end.common.session import FunctionalitySession
from tests.end_to_end.common.statics import MsgDir, User


def add_contact_pair(session : FunctionalitySession,
                     first   : User,
                     second  : User,
                     ) -> None:
    """Exchange hybrid keys concurrently for one additional pair of users."""
    first_id  = session.send(first,  'add_peer_contact', which=second)
    second_id = session.send(second, 'add_peer_contact', which=first)

    session.wait_result(first,  first_id)
    session.wait_result(second, second_id)


def exchange_messages(session  : FunctionalitySession,
                      migrator : User,
                      peer     : User,
                      marker   : str,
                      *,
                      migrated : bool = False,
                      ) -> None:
    """Check both message directions under the requested profile identity."""
    profile = 'new' if migrated else 'old'
    run_action(session, migrator, 'select_migration_contact', which=peer,     profile=profile, owner=migrator)
    run_action(session, peer,     'select_migration_contact', which=migrator, profile=profile, owner=migrator)

    for sender, recipient in ((migrator, peer), (peer, migrator)):
        text = f'{marker}: {sender} to {recipient}'
        run_action(session, sender,    'send_message',  text=text)
        run_action(session, recipient, 'check_message', text=text, direction=MsgDir.Incoming)


def migrate_contacts(session           : FunctionalitySession,
                     migrator          : User,
                     peers             : tuple[User, ...],
                     *,
                     password_required : O[bool] = None,
                     ) -> None:
    """Request a new profile and complete both users' delivery confirmations."""
    policy = {} if password_required is None else {'method': 'check_password_policy', 'enabled': password_required}
    run_action(session, migrator, 'request_profile_migration', peers=list(peers), owner=migrator, **policy)
    for peer in peers:
        run_action(session, peer, 'select_migration_contact', which=migrator, profile='old', owner=migrator)
        run_action(session, peer, 'accept_migration_address', owner=migrator)

        run_action(session, migrator, 'select_migration_contact', which=peer, profile='old', owner=migrator)
        run_action(session, migrator, 'complete_profile_migration', owner=migrator, **policy)


def create_shared_migration_group(session: FunctionalitySession, *, excluded: User = User.Charlie) -> None:
    """Use established friendships or connect fresh users, then share Friends."""
    if session.prepared_users is None:
        for first, second in ((User.Alice, excluded), (User.Alice, User.David), (User.Bob, excluded),
                              (User.Bob, User.David), (excluded, User.David)):
            add_contact_pair(session, first, second)

    run_action(session, User.Alice, 'create_group')
    run_action(session, User.Alice, 'edit_group', members=[User.Bob, excluded, User.David])
    for side in (User.Bob, excluded, User.David):
        members = [peer for peer in session.sides if peer != side]
        run_action(session, side, 'join_expanded_group', name='Friends', members=members)

    marker = 'all four users share Friends before migration'
    run_action(session, User.Alice, 'send_group_message', text=marker)
    for side in (User.Bob, excluded, User.David):
        run_action(session, side, 'check_group_message', text=marker, direction=MsgDir.Incoming)
    refresh_migration_group(session, observer=excluded, revealed=True, profile='old')


def create_replacement_migration_group(session: FunctionalitySession) -> None:
    """Retire Alice's original profile and share a new group with only Bob and David."""
    migrate_contacts(session, User.Alice, (User.Bob, User.David))
    run_action(session, User.Alice, 'select_migration_contact', which=User.Chuck, profile='old')
    run_action(session, User.Alice, 'remove_contact', method='gui')
    run_action(session, User.Alice, 'delete_migration_source')
    run_action(session, User.Alice, 'select_migration_contact', which=User.Bob, profile='new')
    run_action(session, User.Alice, 'create_group')
    run_action(session, User.Alice, 'edit_group', members=[User.Bob, User.David])
    for side, members in ((User.Bob, [User.Alice, User.David]), (User.David, [User.Alice, User.Bob])):
        run_action(session, side, 'select_migration_contact', which=User.Alice, profile='new')
        run_action(session, side, 'join_expanded_group', name='Friends', members=members,
                   member_profiles={User.Alice: 'migrated'})
    for side, members in ((User.Alice, [User.Bob, User.David]),
                          (User.Bob,   [User.Alice, User.David]),
                          (User.David, [User.Alice, User.Bob])):
        run_action(session, side, 'check_group_membership', name='Friends', members=members,
                   member_profiles={User.Alice: 'migrated'})
    run_action(session, User.Chuck, 'check_group_absent')
    run_action(session, User.Chuck, 'check_migration_unseen')
    run_action(session, User.Chuck, 'probe_address_root', which=User.Alice, online=False)


def retire_alice_group_profile(session: FunctionalitySession, *, excluded: User = User.Charlie) -> None:
    """Leave Friends, migrate Bob/David, and retire the excluded contact's profile."""
    run_action(session, User.Alice, 'select_group')
    run_action(session, User.Alice, 'confirm_group_removal')
    migrate_contacts(session, User.Alice, (User.Bob, User.David))

    run_action(session, User.Alice, 'select_migration_contact', which=excluded, profile='old')
    run_action(session, User.Alice, 'remove_contact', method='gui')
    run_action(session, User.Alice, 'delete_migration_source')
    run_action(session, excluded, 'probe_address_root', which=User.Alice, online=False)

    exchange_messages(session, User.Alice, User.Bob,   'Bob after group profile retirement', migrated=True)
    exchange_messages(session, User.Alice, User.David, 'David after group profile retirement', migrated=True)


def refresh_migration_group(session  : FunctionalitySession,
                            *,
                            observer : User = User.Charlie,
                            revealed : bool,
                            profile  : str = 'new',
                            status   : int = 200,
                            ) -> None:
    """Check the excluded contact's graph after real requests to Bob and David."""
    trace_path  = session.root / 'router.log'
    trace_start = trace_path.stat().st_size
    run_action(session, observer, 'refresh_migration_group',
               peers=[User.Bob, User.David], revealed=revealed, profile=profile)

    # A negative graph check must follow actual fetches, including denied fetches.
    with trace_path.open(encoding='utf-8') as trace:
        trace.seek(trace_start)
        requests = trace.read().splitlines()

    group_id = json.loads((session.shared / 'alice.group.json').read_text(encoding='utf-8'))['id']
    for peer in (User.Bob, User.David):
        record = json.loads((session.shared / f'{peer}.address.json').read_text(encoding='utf-8'))
        prefix = f'get {record["address"][:8]} '
        path   = f'/group_member_list/{group_id} {status} '
        if not any(request.startswith(prefix) and path in request for request in requests):
            raise AssertionError(f'{observer} did not fetch {peer} membership with HTTP {status}')
