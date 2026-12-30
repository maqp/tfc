"""Test help paths, the table of contents, and filesystem containment."""

import unittest

from dataclasses import FrozenInstanceError
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.gui.transmitter.help.help_files import (
    HelpFiles,
    HelpPage,
    HelpSection,
    PSK_DISCLAIMER_PATH,
    TFC_THIRD_PARTY_LICENSES_PATH,
)


class TestHelpFiles(unittest.TestCase):
    """Read only articles beneath the configured root and retain title/path associations."""

    def setUp(self) -> None:
        """Create a real article root and a distinct file outside it."""
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name) / 'articles'
        self.root.mkdir()
        self.article = self.root / 'overview.md'
        self.article.write_text('  # Overview\n\nArticle body\n', encoding='utf-8')
        self.outside = Path(self.directory.name) / 'secret.md'
        self.outside.write_text('PRIVATE CONTENT', encoding='utf-8')
        self.wiki = Path(self.directory.name) / 'wiki'
        self.wiki.mkdir()

        class TestFiles(HelpFiles):
            """Resolve Help against isolated Markdown and wiki directories."""

            root         = self.root
            wiki_root    = self.wiki
            general_page = 'overview.md'

        self.files = TestFiles

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_relative_path_removes_application_prefix_and_keeps_nested_path(self) -> None:
        """Existing callers can name help pages with any supported GUI-relative prefix."""
        prefixes = ('', 'src/gui/transmitter/help/help_articles/', 'src/gui/transmitter/help/',
                    'transmitter/help/help_articles/', 'transmitter/help/', 'help/help_articles/',
                    'help/', 'help_articles/')
        for prefix in prefixes:
            with self.subTest(prefix=prefix):
                self.assertEqual(self.files.relative_page_path(' /' + prefix + 'nested/article.md '), 'nested/article.md')
        self.assertEqual(self.files.relative_page_path(''), 'overview.md')
        self.assertEqual(self.files.relative_page_path('help\\overview.md'), 'overview.md')
        self.assertEqual(self.files.resolve_path('help/overview.md'), self.article)
        self.assertEqual(self.files.read_page('overview.md'), '# Overview\n\nArticle body')

    def test_traversal_and_symlink_escape_never_read_an_outside_file(self) -> None:
        """Resolution compares real paths, so an apparently internal symlink cannot disclose another file."""
        link = self.root / 'escaped.md'
        link.symlink_to(self.outside)
        for page in ('../secret.md', 'nested/../../secret.md', 'escaped.md'):
            with self.subTest(page=page):
                with self.assertRaisesRegex(ValueError, 'outside the article directory'):
                    self.files.resolve_path(page)
                result = self.files.read_page(page)
                self.assertIn('Help page unavailable', result)
                self.assertNotIn('PRIVATE CONTENT', result)
        alias = self.root / 'alias.md'
        alias.symlink_to(self.article)
        self.assertEqual(self.files.read_page('alias.md'), self.files.read_page('overview.md'))

    def test_missing_unreadable_and_invalid_utf8_articles_show_unavailable_feedback(self) -> None:
        """Filesystem and decoding errors produce an explicit unavailable article."""
        self.assertIn('`missing.md`', self.files.read_page('missing.md'))
        with patch.object(Path, 'read_text', side_effect=PermissionError('permission denied')):
            self.assertIn('Help page unavailable', self.files.read_page('overview.md'))
        self.article.write_bytes(b'\xff\xfe')
        self.assertIn('Help page unavailable', self.files.read_page('overview.md'))

    def test_psk_overview_can_read_the_bundled_warning(self) -> None:
        """Read the shipped PSK disclaimer through the Help page identifier."""
        page = '7_psk_1_overview.md'
        self.assertEqual(HelpFiles.resolve_path(page), PSK_DISCLAIMER_PATH)
        self.assertIn('# PSK Overview', HelpFiles.read_page(page))

    def test_contents_preserve_injected_nested_titles_and_paths(self) -> None:
        """Accept typed nested help and preserve the declared labels and paths."""
        self.files.toc = (HelpSection('Setup', (HelpPage('Alice', 'alice.md'),
                                               HelpSection('Nested', (HelpPage('Bob', 'bob.md'),)))),
                          HelpPage('Legal', 'legal.md'))
        entries = self.files.toc_entries()
        self.assertEqual(entries, self.files.toc)
        with self.assertRaises(FrozenInstanceError):
            setattr(entries[-1], 'relative_path', 'alice.md')

    def test_default_contents_keep_overview_and_legal_when_the_wiki_is_absent(self) -> None:
        """Keep the default entries available with an empty wiki directory."""
        self.assertEqual(self.files.toc_entries(),
                         (HelpPage('Overview', 'overview.md'),
                          HelpSection('Legal', (HelpPage('Legal Overview', 'legal.md'),))))

    def test_catalog_lists_installed_articles_in_declared_order_and_omits_wiki_home(self) -> None:
        """Use catalog order and labels even when filenames or HTML titles differ."""
        self.files.general_page = 'Help.md'
        for page in ('Home', 'Help', '7_psk_5_import_printouts', '2_local_key_2_rekey',
                     '2_local_key_1_setup', '15_security_design_15_file_transmissions',
                     '15_security_design_14_data_diode_reliability', 'LICENSE', 'LICENSE-3RD-PARTY',
                     '18_other_2_platform_support', '18_other_3_comparison_table', '18_other_4_update_log',
                     '18_other_5_development', '18_other_6_license_wiki'):
            (self.wiki / f'{page}.html').write_text('<title>Title from HTML</title>', encoding='utf-8')
        (self.wiki / '8_messages_0_send_message.html').symlink_to(self.outside)

        self.assertEqual(self.files.wiki_path(self.files.general_page), self.wiki / 'Help.html')
        self.assertEqual(self.files.toc_entries(),
                         (HelpPage('Overview', 'Help.md'),
                          HelpSection('Local Key', (HelpPage('Local Key setup', '2_local_key_1_setup.md'),
                                                    HelpPage('Local Key rekey', '2_local_key_2_rekey.md'))),
                          HelpSection('Pre-Shared Keys', (HelpPage('Import PSK printouts', '7_psk_5_import_printouts.md'),)),
                          HelpSection('Security Design',
                                      (HelpPage('File transmission', '15_security_design_13_file_transmissions.md'),
                                       HelpPage('Data diode reliability', '15_security_design_14_data_diode_reliability.md'))),
                          HelpSection('Other', (HelpPage('Platform support', '18_other_2_platform_support.md'),
                                                HelpPage('Comparison table', '18_other_3_comparison_table.md'),
                                                HelpPage('Update log', '18_other_4_update_log.md'),
                                                HelpPage('Development', '18_other_5_development.md'))),
                          HelpSection('Legal', (HelpPage('Legal Overview', 'legal.md'),
                                                HelpPage('TFC License', 'LICENSE.md'),
                                                HelpPage('Third-Party Licenses', 'LICENSE-3RD-PARTY.md'),
                                                HelpPage('Wiki License', '18_other_6_license_wiki.md')))))

    def test_wiki_only_resolves_flat_markdown_ids_to_installed_html(self) -> None:
        """Resolve flat article filenames and reject nested, non-Markdown, and missing destinations."""
        article = self.wiki / '2_local_key_1_setup.html'
        article.touch()
        self.assertEqual(self.files.wiki_path('2_local_key_1_setup.md'), article)
        for page in ('nested/2_local_key_1_setup.md', '2_local_key_1_setup.html', 'missing.md'):
            with self.subTest(page=page):
                self.assertIsNone(self.files.wiki_path(page))

    def test_wiki_uses_the_same_ids_for_renumbered_articles(self) -> None:
        """Resolve the current and previous filenames to the same sidebar IDs."""
        articles = (
            ('15_security_design_1_security_design.md', '15_security_design_1_security_design',
             '13_security_design_1_security_design'),
            ('15_security_design_2_the_issue_of_endpoint_security.md', '15_security_design_2_the_issue_of_endpoint_security',
             '13_security_design_2_the_issue_of_endpoint_security'),
            ('15_security_design_13_file_transmissions.md', '15_security_design_13_file_transmissions',
             '15_security_design_15_file_transmissions'),
            ('18_other_3_comparison_table.md', '18_other_3_comparison_table', '18_other_2_comparison_table'),
            ('18_other_4_update_log.md', '18_other_4_update_log', '18_other_3_update_log'),
            ('18_other_5_development.md', '18_other_5_development', '18_other_4_development'),
            ('18_other_6_license_wiki.md', '18_other_6_license_wiki', '18_other_5_license_wiki'),
        )
        for page, current, previous in articles:
            with self.subTest(page=page):
                old_article = self.wiki / f'{previous}.html'
                old_article.touch()
                self.assertEqual(self.files.wiki_path(page), old_article)
                self.assertEqual(self.files.wiki_page_id(old_article), page)

                new_article = self.wiki / f'{current}.html'
                new_article.touch()
                self.assertEqual(self.files.wiki_path(page), new_article)
                self.assertEqual(self.files.wiki_page_id(new_article), page)
                self.assertEqual(self.files.wiki_path(f'{previous}.md'), new_article)

    def test_wiki_prefers_the_current_contact_article_and_accepts_the_old_filename(self) -> None:
        """Keep the contact form's Help link valid across installed wiki versions."""
        page     = '5_contacts_1_add_contact.md'
        legacy   = self.wiki / '5_contacts_1_add_tfc_address.html'
        previous = self.wiki / '5_adding_a_contact.html'
        current  = self.wiki / '5_contacts_1_add_contact.html'

        self.assertIsNone(self.files.wiki_path(page))
        legacy.touch()
        self.assertEqual(self.files.wiki_path(page), legacy)
        self.assertEqual(self.files.wiki_page_id(legacy), page)

        previous.touch()
        current.symlink_to(self.outside)
        self.assertEqual(self.files.wiki_path(page), previous)
        current.unlink()
        current.touch()
        self.assertEqual(self.files.wiki_path(page), current)
        self.assertEqual(self.files.wiki_page_id(current), page)
        self.assertEqual(self.files.wiki_path(previous.with_suffix('.md').name), current)

    def test_declassification_article_uses_one_sidebar_entry_across_wiki_versions(self) -> None:
        """Use the same contextual Help page for current and older wiki bundles."""
        page    = '12_data_transport_1_declassify.md'
        legacy  = self.wiki / '10_data_passthrough_2_declassify.html'
        current = self.wiki / '12_data_transport_1_declassify.html'

        (self.wiki / 'Home.html').touch()
        legacy.write_text('<title>Older file export guide</title>', encoding='utf-8')
        self.assertEqual(self.files.wiki_path(page), legacy)
        self.assertEqual(self.files.wiki_page_id(legacy), page)
        self.assertIn(HelpSection('File Transfer', (HelpPage('Declassify files', page),)),
                      self.files.toc_entries())

        current.write_text('<title>Declassifying files</title>', encoding='utf-8')
        self.assertEqual(self.files.wiki_path(page), current)
        self.assertEqual(self.files.wiki_page_id(current), page)
        self.assertEqual(self.files.wiki_path(legacy.with_suffix('.md').name), current)
        self.assertIn(HelpSection('File Transfer', (HelpPage('Declassify files', page),)),
                      self.files.toc_entries())

    def test_third_party_notices_include_current_dependencies_and_omit_retired_ones(self) -> None:
        """Keep the shipped legal notices aligned with the supported dependency set."""
        notices = TFC_THIRD_PARTY_LICENSES_PATH.read_text(encoding='utf-8')
        for retired_dependency in ('appdirs', 'cfg-if', 'Chardet', 'distlib', 'gnome-terminal',
                                   'importlib_metadata', 'net-tools', 'py-filelock', 'python3-tk',
                                   'Six library', 'Terminator', 'virtualenv', 'zipp'):
            with self.subTest(retired_dependency=retired_dependency):
                self.assertNotIn(retired_dependency, notices)
        for current_dependency in ('The Blinker library', 'The Charset Normalizer library'):
            with self.subTest(current_dependency=current_dependency):
                self.assertIn(current_dependency, notices)
