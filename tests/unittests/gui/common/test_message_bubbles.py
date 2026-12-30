"""Test message lanes, timestamp identity, and escaped file metadata.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from datetime import datetime
from urllib.parse import unquote
from xml.etree import ElementTree

from src.gui.common.message_bubbles import (
    file_bubble_content_html,
    message_bubble_html,
    message_revisions_link,
    progress_line_html,
    timestamp_tooltip_html,
    timestamp_tooltip_text,
    WHISPER_BUBBLE_BORDER_WIDTH,
    WHISPER_BUBBLE_DASH_GAP,
    WHISPER_BUBBLE_DASH_LENGTH,
)
from src.gui.common.theme.colors import CARD_INPUT, TEXT_MUTED


class TestMessageBubbles(unittest.TestCase):
    """Inspect the generated markup before Qt rewrites it."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_timestamp_links_keep_full_date_and_seconds(self) -> None:
        """Identical compact labels on different days retain their own full timestamps."""
        for day in (16, 17):
            with self.subTest(day=day):
                timestamp = datetime(2026, 7, day, 14, 2, 31)
                anchor = ElementTree.fromstring(timestamp_tooltip_html('<b>14:02:31</b>', timestamp, '#999999'))
                self.assertEqual(anchor.findall('b')[0].text, '14:02:31')
                self.assertTrue(anchor.attrib['href'].startswith('tfc-timestamp:'))
                self.assertIn('%20', anchor.attrib['href'])
                self.assertEqual(timestamp_tooltip_text(anchor.attrib['href']), f'2026-07-{day} 14:02:31')
                self.assertIn('text-decoration:none', anchor.attrib['style'])
        self.assertEqual(timestamp_tooltip_text('https://example.com'), '')
        self.assertEqual(timestamp_tooltip_text(''), '')

    def test_progress_is_rounded_clamped_and_has_no_zero_width_cells(self) -> None:
        """Only active track segments are rendered, with widths totaling 100%."""
        for progress, expected in ((-1, [('100%', '#123456')]),
                                   (0, [('100%', '#123456')]),
                                   (.375, [('38%', '#abcdef'), ('62%', '#123456')]),
                                   (1, [('100%', '#abcdef')]),
                                   (2, [('100%', '#abcdef')])):
            with self.subTest(progress=progress):
                table = ElementTree.fromstring(progress_line_html(progress, '#abcdef', '#123456'))
                self.assertEqual([(cell.attrib['width'], cell.attrib['bgcolor'])
                                  for cell in table.findall('./tr/td')], expected)
                self.assertEqual(table.attrib['width'], '100%')
        default = ElementTree.fromstring(progress_line_html(0, '#abcdef'))
        self.assertEqual(default.findall('./tr/td')[0].attrib['bgcolor'], CARD_INPUT)

    def test_file_metadata_and_link_targets_cannot_inject_markup(self) -> None:
        """Both file links retain the target while filename and size remain literal text."""
        name = '<script>秘密 & "report"</script>'
        size = '<b>23 & 42 MB</b>'
        href = 'tfc-file:/tmp/" onclick="attack&x=<tag>'
        table = ElementTree.fromstring(file_bubble_content_html(file_name=name, file_size=size,
                                                               text_color='#abcdef', link_href=href))
        anchors = table.findall('.//a')
        self.assertEqual([anchor.attrib['href'] for anchor in anchors], [href, href])
        self.assertEqual([anchor.text for anchor in anchors], ['📄', name])
        self.assertEqual(table.findall('.//div')[-1].text, size)
        self.assertEqual(table.findall('.//div')[-1].attrib['style'], f'color:{TEXT_MUTED}; margin-top:2px;')
        self.assertEqual(table.findall('.//script'), [])
        self.assertEqual(table.findall('.//b'), [])
        self.assertTrue(all(set(anchor.attrib) == {'href', 'style'} for anchor in anchors))

    def test_unlinked_file_with_no_size_has_no_empty_metadata(self) -> None:
        """Pending files display the filename and icon without clickable targets or blank size rows."""
        table = ElementTree.fromstring(file_bubble_content_html(file_name='report.txt', file_size='',
                                                               text_color='#eeeeee'))
        self.assertEqual(table.findall('.//a'), [])
        self.assertEqual([node.text for node in table.findall('.//div')], ['report.txt'])
        sized = ElementTree.fromstring(file_bubble_content_html(file_name='report.txt', file_size='1 MB',
                                                               text_color='#eeeeee', metadata_color='#112233'))
        self.assertIn('color:#112233', sized.findall('.//div')[-1].attrib['style'])

    def test_file_progress_spans_both_metadata_columns(self) -> None:
        """Place the bar in a full-width row below the icon and file details."""
        progress = progress_line_html(0.25, '#abcdef')
        content  = file_bubble_content_html(file_name     = 'report.txt',
                                            file_size     = '1 MB',
                                            text_color    = '#eeeeee',
                                            footer_html   = progress)
        table    = ElementTree.fromstring(content)
        metadata, footer_row = table.findall('tr')
        self.assertEqual(len(metadata.findall('td')), 2)
        self.assertEqual(table.attrib['width'], '100%')
        progress_cell, = footer_row.findall('td')
        self.assertEqual(progress_cell.attrib['colspan'], '2')
        self.assertEqual(progress_cell.findall('./table/tr/td')[0].attrib['width'], '25%')

    def test_outgoing_lane_places_control_after_content_and_timestamp(self) -> None:
        """A prepared header and control remain associated with the same outgoing message."""
        rendered = message_bubble_html(content_html='<b>Hello &amp; goodbye</b>', timestamp_html='14:02:31',
                                       outgoing=True, background='#007766', text_color='#eeeeee',
                                       header_html='<i>Alice</i>', header_color='#123456',
                                       timestamp_color='#654321', trailing_html='<a href="cancel">X</a>')
        cells = ElementTree.fromstring(rendered).findall('./tr/td')
        self.assertEqual([cell.attrib['width'] for cell in cells], ['18%', '82%'])
        self.assertEqual(cells[1].attrib['align'], 'right')
        self.assertLess(rendered.index('Alice'), rendered.index('Hello'))
        self.assertLess(rendered.index('Hello'), rendered.index('14:02:31'))
        self.assertLess(rendered.index('14:02:31'), rendered.index('href="cancel"'))
        self.assertIn('padding:6px 0 6px 8px; background:transparent;', rendered)
        self.assertIn('color:#123456; font-weight:700', rendered)
        self.assertIn('color:#654321;', rendered)
        self.assertEqual(cells[1].findall('.//b')[0].text, 'Hello & goodbye')

    def test_incoming_lane_omits_outgoing_control_and_optional_header(self) -> None:
        """Receive-only rows keep controls out of the left lane and preserve ordinary frame colors."""
        rendered = message_bubble_html(content_html='Bob', timestamp_html='12:00', outgoing=False,
                                       background='#445566', text_color='#eeeeee', trailing_html='CANCEL')
        cells = ElementTree.fromstring(rendered).findall('./tr/td')
        self.assertEqual([cell.attrib['width'] for cell in cells], ['82%', '18%'])
        self.assertEqual(cells[0].attrib['align'], 'left')
        self.assertNotIn('CANCEL', rendered)
        self.assertNotIn('font-weight:700', rendered)
        self.assertNotIn('dashed', rendered)
        self.assertIn('bgcolor="#445566"', rendered)

    def test_message_without_timestamp_omits_empty_timestamp_row(self) -> None:
        """Render the message body without reserving space for an absent timestamp."""
        rendered = message_bubble_html(content_html   = 'Waiting for approval',
                                       timestamp_html = '',
                                       outgoing       = False,
                                       background     = '#445566',
                                       text_color     = '#eeeeee')
        table = ElementTree.fromstring(rendered)
        self.assertEqual([row.text for row in table.findall('.//div')], ['Waiting for approval'])

    def test_whisper_outline_uses_each_messages_text_color(self) -> None:
        """The custom painter marker is specific to its bubble, including when there is no control."""
        for color in ('#eeeeee', '#102030'):
            with self.subTest(color=color):
                rendered = message_bubble_html(content_html='Quiet', timestamp_html='12:00', outgoing=True,
                                               background='#007766', text_color=color, whisper=True)
                table = ElementTree.fromstring(rendered).findall('./tr/td/table')[0]
                self.assertIn(f'border:0 dashed {color};', table.attrib['style'])
        self.assertEqual(WHISPER_BUBBLE_BORDER_WIDTH, 2)
        self.assertEqual(WHISPER_BUBBLE_DASH_LENGTH, 9)
        self.assertEqual(WHISPER_BUBBLE_DASH_GAP, 3)

    def test_revision_link_retains_message_author_direction_and_precise_timestamp(self) -> None:
        """Encode author delimiters without losing the original message identity."""
        timestamp  = datetime(2026, 7, 16, 14, 2, 31, 123456)
        message_id = b'\x00\x01\xff'
        sender     = 'Alice: Bob / 秘密 & "name"'

        for outgoing in (False, True):
            with self.subTest(outgoing=outgoing):
                link = message_revisions_link(message_id, timestamp, sender, outgoing)
                self.assertEqual(link,
                                 f'tfc-message-revisions:0001ff:{int(outgoing)}:2026-07-16T14:02:31.123456:'
                                 'Alice%3A%20Bob%20%2F%20%E7%A7%98%E5%AF%86%20%26%20%22name%22')

    def test_edited_label_escapes_its_link_and_precedes_timestamp(self) -> None:
        """Keep a revision target in one href attribute without injecting markup."""
        link     = 'tfc-message-revisions:" onclick="attack&x=<tag>'
        rendered = message_bubble_html(content_html='edited content', timestamp_html='14:02:31',
                                       outgoing=False, background='#445566', text_color='#eeeeee',
                                       timestamp_color='#654321', revisions_link=link)
        table  = ElementTree.fromstring(rendered.replace('&middot;', '&#183;'))
        anchor = table.findall('.//a')[0]
        self.assertEqual(anchor.attrib, {'href': link,
                                        'style': 'color:#654321; text-decoration:none;'})
        self.assertEqual(anchor.text, 'Edited')
        self.assertEqual(anchor.tail, ' · 14:02:31')
        self.assertEqual(table.findall('.//tag'), [])
        self.assertIn('edited content', rendered)

    def test_menu_metadata_stays_inside_its_own_bubble(self) -> None:
        """Include a deadline or sent actions with the exact message ID."""
        for delete_at, sent_actions in ((123, False), (0, True), (123, True)):
            with self.subTest(delete_at=delete_at, sent_actions=sent_actions):
                rendered = message_bubble_html(content_html='message', timestamp_html='14:02:31',
                                               outgoing=sent_actions, background='#445566', text_color='#eeeeee',
                                               delete_at=delete_at, sent_actions=sent_actions,
                                               message_id=b'\x00\xff')
                anchors = ElementTree.fromstring(rendered).findall('.//a')
                self.assertEqual(len(anchors), 1)
                self.assertEqual(anchors[0].attrib,
                                 {'name': f'tfc-message-menu:{delete_at}:{int(sent_actions)}:00ff'})
                self.assertLess(rendered.index('name="tfc-message-menu:'), rendered.index('>message</div>'))

    def test_forward_metadata_preserves_exact_text_without_injecting_markup(self) -> None:
        """Retain whitespace and Unicode in trusted metadata even without a message ID."""
        text = '  First line\n<tag> & "quotes" %20 🧅  '

        rendered = message_bubble_html(content_html='Visible content', timestamp_html='14:02:31',
                                       outgoing=True, background='#445566', text_color='#eeeeee',
                                       sent_actions=True, forward_text=text)
        anchors = ElementTree.fromstring(rendered).findall('.//a')
        self.assertEqual(len(anchors), 2)
        self.assertEqual(unquote(anchors[0].attrib['name'].removeprefix('tfc-message-forward:')), text)
        self.assertEqual(anchors[1].attrib['name'], 'tfc-message-menu:0:1:')
        self.assertNotIn('<tag>', rendered)
        self.assertNotIn(text, rendered)

    def test_forward_metadata_requires_sent_actions_but_accepts_empty_text(self) -> None:
        """Exclude received rows and distinguish an empty body from missing forwarding data."""
        for sent_actions, text, expected in ((False, 'received', False), (True, None, False), (True, '', True)):
            with self.subTest(sent_actions=sent_actions, text=text):
                rendered = message_bubble_html(content_html='Visible content', timestamp_html='14:02:31',
                                               outgoing=sent_actions, background='#445566', text_color='#eeeeee',
                                               sent_actions=sent_actions, forward_text=text)
                self.assertEqual('tfc-message-forward:' in rendered, expected)


if __name__ == '__main__':
    unittest.main()
