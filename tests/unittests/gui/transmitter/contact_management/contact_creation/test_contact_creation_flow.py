"""Test restored contact drafts and exact public-key exchange arguments."""

import os
import unittest

from unittest.mock import Mock

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QWidget

from src.backend.transmitter.key_exchanges.hybrid_key_models import MLKEM1024X448PublicKeyDisplay
from src.common.exceptions import SoftError
from src.common.statics import KexMethod
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.contact_management.contact_creation.contact_creation_flow import ContactCreationFlow
from tests.factories import nick_to_contact_pub_key


class TestContactCreationFlow(unittest.TestCase):
    """Bind a restored draft and exchange request to the supplied owner, profile and backend."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for real restored account fields."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare separate local and remote identities at a process-free backend boundary."""
        self.owner = QWidget()
        self.address = nick_to_contact_pub_key('Bob').onion_address
        self.own_address = nick_to_contact_pub_key('Source').onion_address
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.onion_service = Mock(onion_addr_user=self.own_address)
        self.backend.list_contacts.return_value = []

    def tearDown(self) -> None:
        """Delete restored forms and their owned reveal timers."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_default_flow_opens_an_empty_hybrid_draft_without_starting_exchange(self) -> None:
        """Opening contact creation cannot implicitly choose a recipient or begin backend work."""
        dialog = ContactCreationFlow().create_dialog(self.owner, self.backend)
        self.assertIs(dialog.parentWidget(), self.owner)
        self.assertIs(dialog._backend, self.backend)
        self.assertEqual(dialog.address, '')
        self.assertEqual(dialog.entered_nick, '')
        self.assertEqual(dialog.kex_type, KexMethod.MLKEM1024_X448)
        self.assertFalse(dialog.can_submit)
        self.assertFalse(ContactCreationFlow.uses_psk(dialog))
        self.backend.begin_mlkem1024x448_contact_add.assert_not_called()

    def test_restored_flow_preserves_profile_address_nickname_and_psk_choice(self) -> None:
        """The adapter passes each saved value and its explicit profile to the actual form."""
        profile_id = 'b' * 64
        flow = ContactCreationFlow(self.address, '  Bob  ', KexMethod.PSK)
        dialog = flow.create_dialog(self.owner, self.backend, '#abcdef', profile_id)
        self.assertIs(dialog.parentWidget(), self.owner)
        self.assertIs(dialog._backend, self.backend)
        self.assertEqual(dialog._profile_id_hex, profile_id)
        self.assertEqual(dialog.address, self.address)
        self.assertEqual(dialog.entered_nick, 'Bob')
        self.assertEqual(dialog._nick.text(), '  Bob  ')
        self.assertEqual(dialog.kex_type, KexMethod.PSK)
        self.assertTrue(flow.uses_psk(dialog))
        self.assertIn('#abcdef', dialog._add_contact_scroll.styleSheet())
        self.backend.queue_partial_tfc_address.assert_called_once_with(self.address, profile_id)
        self.backend.begin_mlkem1024x448_contact_add.assert_not_called()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_public_key_exchange_passes_the_exact_remote_address_nick_and_type_once(self) -> None:
        """Public-key setup uses the form's selected remote identity and retains the exact trusted backend result."""
        dialog = ContactCreationFlow(self.address, 'Bob').create_dialog(self.owner, self.backend)
        result = MLKEM1024X448PublicKeyDisplay('Saved Bob', self.own_address, self.address, 'backend public key')
        self.backend.begin_mlkem1024x448_contact_add.return_value = result
        returned = ContactCreationFlow.begin_public_key_exchange(self.backend, dialog)
        self.backend.begin_mlkem1024x448_contact_add.assert_called_once_with(self.address, 'Bob', KexMethod.MLKEM1024_X448)
        self.assertIs(returned, result)
        self.assertNotEqual(returned.contact_address, returned.user_address)

    def test_unnamed_draft_uses_address_hint_and_other_drafts_do_not_redirect_the_request(self) -> None:
        """A second recipient's form cannot overwrite the selected unnamed account or its nickname fallback."""
        other_address = nick_to_contact_pub_key('Carol').onion_address
        first = ContactCreationFlow(self.address).create_dialog(self.owner, self.backend)
        other = ContactCreationFlow(other_address, 'Carol', KexMethod.PSK).create_dialog(self.owner, self.backend)
        ContactCreationFlow.begin_public_key_exchange(self.backend, first)
        self.backend.begin_mlkem1024x448_contact_add.assert_called_once_with(self.address, self.address[:5],
                                                                         KexMethod.MLKEM1024_X448)
        self.assertEqual(other.address, other_address)
        self.assertTrue(ContactCreationFlow.uses_psk(other))

    def test_backend_rejection_raises_an_error_and_leaves_the_form_open(self) -> None:
        """The owning workflow receives backend failure so it can retain and correct the same draft."""
        dialog = ContactCreationFlow(self.address, 'Bob').create_dialog(self.owner, self.backend)
        error = SoftError('Traffic Masking enabled', output=False)
        self.backend.begin_mlkem1024x448_contact_add.side_effect = error
        with self.assertRaises(SoftError) as caught:
            ContactCreationFlow.begin_public_key_exchange(self.backend, dialog)
        self.assertIs(caught.exception, error)
        self.backend.begin_mlkem1024x448_contact_add.assert_called_once_with(self.address, 'Bob', KexMethod.MLKEM1024_X448)
        self.assertEqual(dialog.address, self.address)
        self.assertEqual(dialog.result(), dialog.DialogCode.Rejected.value)
