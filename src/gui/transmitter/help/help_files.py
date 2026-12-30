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
from pathlib import Path
from typing import Optional as O, TypeAlias


TRANSMITTER_HELP_ROOT          = Path(__file__).resolve().parent
TRANSMITTER_HELP_ARTICLES_ROOT = TRANSMITTER_HELP_ROOT / 'help_articles'

PSK_DISCLAIMER_ARTICLE = 'key_exchanges/psk_disclaimer.md'
PSK_DISCLAIMER_PATH    = TRANSMITTER_HELP_ARTICLES_ROOT / PSK_DISCLAIMER_ARTICLE

TFC_PROJECT_ROOT = TRANSMITTER_HELP_ROOT.parents[3]
TFC_LICENSE_PATH = TFC_PROJECT_ROOT / 'LICENSE.md'

TFC_THIRD_PARTY_LICENSES_PATH = TFC_PROJECT_ROOT / 'LICENSE-3RD-PARTY.md'

TRANSMITTER_HELP_LEGAL_PAGE        = 'legal.md'
TRANSMITTER_HELP_WIKI_LICENSE_PAGE = '18_other_6_license_wiki.md'

WIKI_SLIDER_IMAGES = 'images/help-sliders'

WIKI_ARTICLES = {
    'Threat Model': {
        'Overview'                   : '0_threat_model_1_overview.md',
        'What TFC Protects You From' : '0_threat_model_2_protections.md',
        'Attacks Against TFC'        : '0_threat_model_3_attacks.md',
    },
    'User Guide': {
        'How to use TFC': 'How-to-use.md',
    },
    'Master Password': {
        'Create the master password' : '1_master_password_1_create.md',
        'Change the master password' : '1_master_password_2_change.md',
    },
    'Local Key': {
        'Local Key setup' : '2_local_key_1_setup.md',
        'Local Key rekey' : '2_local_key_2_rekey.md',
    },
    'Relay Setup': {
        'Set up the Relay Program': '3_relay_setup.md',
    },
    'Profiles': {
        'Profile options'    : '4_profiles_1_options.md',
        'Profile scheduling' : '4_profiles_2_scheduling.md',
    },
    'Contacts': {
        'Add a contact'    : '5_contacts_1_add_contact.md',
        'Share a contact'  : '5_contacts_2_share_contact.md',
        'Block a contact'  : '5_contacts_3_block_contact.md',
        'Remove a contact' : '5_contacts_4_remove_contact.md',
    },
    'Public Key Exchange': {
        'Exchange public keys'             : '6_public_key_0_exchange.md',
        'Verify public key fingerprints'   : '6_public_key_1_fingerprints.md',
        'Verify fingerprints face-to-face' : '6_public_key_2_fp_printouts.md',
    },
    'Pre-Shared Keys': {
        'PSK overview'            : '7_psk_1_overview.md',
        'Create PSK printouts'    : '7_psk_2_create_printout.md',
        'Create PSK thumb drives' : '7_psk_3_create_thumbdrive.md',
        'Exchange PSKs'           : '7_psk_4_exchange.md',
        'Import PSK printouts'    : '7_psk_5_import_printouts.md',
        'Import PSK thumb drives' : '7_psk_6_import_thumbdrive.md',
    },
    'Messages': {
        'Send a message'            : '8_messages_0_send_message.md',
        'Emoji browser'             : '8_messages_1_emoji_browser.md',
        'Edit a message'            : '8_messages_2_edit_message.md',
        'Delete a message'          : '8_messages_3_delete_message.md',
        'Self-destructing messages' : '8_messages_4_self_destructing_messages.md',
        'Message log'               : '8_messages_5_message_log.md',
        'Search the message log'    : '8_messages_6_message_log_search.md',
        'Export the message log'    : '8_messages_7_message_log_export.md',
    },
    'Files': {
        'Transfer files': '9_file_transfer.md',
    },
    'Groups': {
        'Create a group'               : '10_groups_1_create_group.md',
        'Add and remove group members' : '10_groups_2_add_rem_members.md',
        'Leave a group'                : '10_groups_3_exit_group.md',
    },
    'Profile Migration': {
        'Migrate contacts'         : '11_profile_migration_1_migrate_contacts.md',
        'Change a contact address' : '11_profile_migration_2_change_address.md',
    },
    'File Transfer': {
        'Classify files'   : '12_data_transport_0_classify.md',
        'Declassify files' : '12_data_transport_1_declassify.md',
        'File passthrough' : '12_data_transport_2_passthrough.md',
    },
    'Utilities': {
        'TFC Help'                  : '13_misc_0_help.md',
        'About'                     : '13_misc_1_about.md',
        'On-screen keyboard'        : '13_misc_2_osk.md',
        'Lock TFC'                  : '13_misc_3_lock_screen.md',
        'Pin profiles and contacts' : '13_misc_4_pin_profiles_and_contacts.md',
        'Contact settings'          : '13_misc_5_contact_settings.md',
        'Tor circuits'              : '13_misc_6_tor_circuits.md',
        'Endpoint wipe'             : '13_misc_7_wipe.md',
        'Traffic masking'           : '13_misc_8_traffic_masking.md',
    },
    'Settings': {
        'Transmitter settings'     : '14_tfc_settings_1_transmitter_settings.md',
        'Data diode configuration' : '14_tfc_settings_2_data_diode_configuration.md',
        'Require resends'          : '14_tfc_settings_3_require_resends.md',
    },
    'Security Design': {
        'Overview'                                 : '15_security_design_1_security_design.md',
        'The issue of endpoint security'           : '15_security_design_2_the_issue_of_endpoint_security.md',
        'Roles of TFC computers and programs'      : '15_security_design_3_roles_of_tfc_computers_and_programs.md',
        'Cryptographic design'                     : '15_security_design_4_cryptographic_design.md',
        'Master key and data at rest'              : '15_security_design_5_master_key_and_data_at_rest.md',
        'Local Keys and Transmitter/Receiver sync' : '15_security_design_6_local_key.md',
        'Profiles'                                 : '15_security_design_7_profiles.md',
        'Contact discovery'                        : '15_security_design_8_contact_discovery.md',
        'Public key exchange'                      : '15_security_design_9_public_key_exchange.md',
        'Pre-shared keys'                          : '15_security_design_10_psk.md',
        'End-to-end encrypted group conversations' : '15_security_design_11_group_conversations.md',
        'Traffic masking'                          : '15_security_design_12_traffic_masking.md',
        'File transmission'                        : '15_security_design_13_file_transmissions.md',
        'Data diode reliability'                   : '15_security_design_14_data_diode_reliability.md',
        'Code quality and security'                : '15_security_design_15_code_quality_and_llm_usage.md',
    },
    'Building a Data Diode': {
        'Breadboard data diode' : '16_data_diode_building_1_breadboard.md',
        'Perfboard data diode'  : '16_data_diode_building_2_perfboard.md',
        'PCB data diode'        : '16_data_diode_building_3_pcb.md',
    },
    'Installation': {
        'Key verification'                : '17_installation_1_key_verification.md',
        'Hardware-isolated configuration' : '17_installation_2_hw_isolated.md',
        'Qubes-isolated configuration'    : '17_installation_3_qubes_isolated.md',
        'Local testing'                   : '17_installation_4_local_testing.md',
        'Installer one-liner'             : '17_installation_5_one_liner.md',
    },
    'Other': {
        'FAQ'              : '18_other_1_faq.md',
        'Platform support' : '18_other_2_platform_support.md',
        'Comparison table' : '18_other_3_comparison_table.md',
        'Update log'       : '18_other_4_update_log.md',
        'Development'      : '18_other_5_development.md',
    },
    'Legal': {
        'Legal Overview'       : TRANSMITTER_HELP_LEGAL_PAGE,
        'TFC License'          : TFC_LICENSE_PATH.name,
        'Third-Party Licenses' : TFC_THIRD_PARTY_LICENSES_PATH.name,
        'Wiki License'         : TRANSMITTER_HELP_WIKI_LICENSE_PAGE,
    },
}

TRANSMITTER_HELP_GENERAL_PAGE                = 'Help.md'
TRANSMITTER_HELP_LOCAL_KEY_PAGE              = WIKI_ARTICLES['Local Key']['Local Key setup']
TRANSMITTER_HELP_NEW_ACCOUNT_PAGE            = WIKI_ARTICLES['Contacts']['Add a contact']
TRANSMITTER_HELP_PROFILES_PAGE               = WIKI_ARTICLES['Profiles']['Profile options']
TRANSMITTER_HELP_KEY_EXCHANGE_PAGE           = WIKI_ARTICLES['Public Key Exchange']['Exchange public keys']
TRANSMITTER_HELP_FINGERPRINTS_PAGE           = WIKI_ARTICLES['Public Key Exchange']['Verify public key fingerprints']
TRANSMITTER_HELP_PROFILE_MIGRATION_PAGE      = WIKI_ARTICLES['Profile Migration']['Migrate contacts']
TRANSMITTER_HELP_CONTACT_ADDRESS_CHANGE_PAGE = WIKI_ARTICLES['Profile Migration']['Change a contact address']
TRANSMITTER_HELP_DECLASSIFYING_FILES_PAGE    = WIKI_ARTICLES['File Transfer']['Declassify files']

BUNDLED_HELP_ARTICLES = {WIKI_ARTICLES['Pre-Shared Keys']['PSK overview']: PSK_DISCLAIMER_ARTICLE}

# Earlier installations may still contain these rendered articles.
WIKI_REDIRECTS = {
    'use_guide.md'                                           : TRANSMITTER_HELP_GENERAL_PAGE,
    '5_adding_a_contact.md'                                  : TRANSMITTER_HELP_NEW_ACCOUNT_PAGE,
    '5_contacts_1_add_tfc_address.md'                        : TRANSMITTER_HELP_NEW_ACCOUNT_PAGE,
    '6_public_key_1_exchange.md'                             : TRANSMITTER_HELP_KEY_EXCHANGE_PAGE,
    '6_public_key_2_fingerprints.md'                         : TRANSMITTER_HELP_FINGERPRINTS_PAGE,
    '8_profile_migration_1_migrate_contacts.md'              : TRANSMITTER_HELP_PROFILE_MIGRATION_PAGE,
    '8_profile_migration_2_change_address.md'                : TRANSMITTER_HELP_CONTACT_ADDRESS_CHANGE_PAGE,
    '10_data_transport_2_declassify.md'                      : TRANSMITTER_HELP_DECLASSIFYING_FILES_PAGE,
    '10_data_passthrough_2_declassify.md'                    : TRANSMITTER_HELP_DECLASSIFYING_FILES_PAGE,
    '13_security_design_1_security_design.md'                : WIKI_ARTICLES['Security Design']['Overview'],
    '13_security_design_2_the_issue_of_endpoint_security.md' : WIKI_ARTICLES['Security Design']['The issue of endpoint security'],
    '15_security_design_15_file_transmissions.md'            : WIKI_ARTICLES['Security Design']['File transmission'],
    '17_installation_1_hw_isolated.md'                       : WIKI_ARTICLES['Installation']['Hardware-isolated configuration'],
    '17_installation_2_qubes_isolated.md'                    : WIKI_ARTICLES['Installation']['Qubes-isolated configuration'],
    '17_installation_3_local_testing.md'                     : WIKI_ARTICLES['Installation']['Local testing'],
    '17_installation_4_one_liner.md'                         : WIKI_ARTICLES['Installation']['Installer one-liner'],
    '18_other_2_comparison_table.md'                         : WIKI_ARTICLES['Other']['Comparison table'],
    '18_other_3_update_log.md'                               : WIKI_ARTICLES['Other']['Update log'],
    '17_other_3_update_log.md'                               : WIKI_ARTICLES['Other']['Update log'],
    '16_other_3_update_log.md'                               : WIKI_ARTICLES['Other']['Update log'],
    '18_other_4_development.md'                              : WIKI_ARTICLES['Other']['Development'],
    '18_other_5_license_wiki.md'                             : TRANSMITTER_HELP_WIKI_LICENSE_PAGE,
}


def wiki_page_filenames(page: str) -> tuple[str, ...]:
    """Return the flat article filename followed by archived filenames."""
    current = WIKI_REDIRECTS.get(page, page)
    return current, *(old for old, target in WIKI_REDIRECTS.items() if target == current)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(frozen=True, slots=True)
class HelpPage:
    """One selectable page in the help table of contents."""
    title         : str
    relative_path : str


@dataclass(frozen=True, slots=True)
class HelpSection:
    """One titled branch of nested help entries."""
    title   : str
    entries : tuple['HelpEntry', ...]


HelpEntry: TypeAlias = HelpPage | HelpSection


class HelpFiles:
    """Installed wiki and bundled help documents."""
    root         : Path                     = TRANSMITTER_HELP_ARTICLES_ROOT
    wiki_root    : Path                     = TFC_PROJECT_ROOT / 'wiki'
    toc          : O[tuple[HelpEntry, ...]] = None
    general_page : str                      = TRANSMITTER_HELP_GENERAL_PAGE

    @classmethod
    def relative_page_path(cls, relative_path: str) -> str:
        """Return the page path relative to the Transmitter help directory."""
        # Use forward slashes and remove application-level help path prefixes.
        page = str(relative_path).strip().lstrip('/').replace('\\', '/')
        if not page:
            return cls.general_page

        for prefix in ('src/gui/transmitter/help/help_articles/',
                       'src/gui/transmitter/help/',
                       'transmitter/help/help_articles/',
                       'transmitter/help/',
                       'help/help_articles/',
                       'help/'):
            if page.startswith(prefix):
                page = page[len(prefix):]
                break

        if page.startswith('help_articles/'):
            return page[len('help_articles/'):]

        return page

    @classmethod
    def toc_entries(cls) -> tuple[HelpEntry, ...]:
        """Use the installed wiki for the default table of contents."""
        if cls.toc is not None:
            return cls.toc

        entries: list[HelpEntry] = [HelpPage('Overview', cls.general_page)]
        for category, articles in WIKI_ARTICLES.items():
            # Keep the bundled trademark notice available even without installed HTML.
            pages = tuple(HelpPage(title, filename) for title, filename in articles.items()
                          if filename == TRANSMITTER_HELP_LEGAL_PAGE or cls.wiki_path(filename) is not None)
            if pages:
                entries.append(HelpSection(category, pages))
        return tuple(entries)

    @classmethod
    def wiki_path(cls, page: str) -> O[Path]:
        """Find the installed HTML corresponding to a help page within the wiki root."""
        for filename in wiki_page_filenames(page):
            if Path(filename).name != filename or not filename.endswith('.md'):
                return None
            path = cls.wiki_root / Path(filename).with_suffix('.html')
            if path.is_file() and path.resolve().is_relative_to(cls.wiki_root.resolve()):
                return path
        return None

    @staticmethod
    def wiki_page_id(path: Path) -> str:
        """Return the page ID shared by the sidebar, deep links and contextual Help."""
        page = path.with_suffix('.md').name
        return WIKI_REDIRECTS.get(page, page)

    @classmethod
    def resolve_path(cls, relative_path: str) -> Path:
        """Resolve a help page while rejecting paths outside the article root."""
        # Resolve both paths before comparison so traversal and symlink escapes fail closed.
        root = cls.root.resolve()
        page = cls.relative_page_path(relative_path)
        path = (root / BUNDLED_HELP_ARTICLES.get(page, page)).resolve()
        if not path.is_relative_to(root):
            raise ValueError('Help page resolves outside the article directory.')

        return path

    @classmethod
    def read_page(cls, relative_path: str) -> str:
        """Return Markdown for the requested help page."""
        page = cls.relative_page_path(relative_path)
        try:
            path = cls.resolve_path(page)
            return path.read_text(encoding='utf-8').strip()
        except (OSError, ValueError):
            return f'# Help page unavailable\n\nThe help page `{page}` could not be loaded.'
