"""Wallet approval and authenticated bridge tests."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from zkmandate_sdk.wallet import Wallet
from zkmandate_sdk.client import MandateMCPClient
from zkmandate_sdk.cli_bridge import CLIBridge
from zkmandate_sdk.policy import PolicyEngine

class ClientTests(unittest.TestCase):
    def test_no_proxy_raises(self):
        with tempfile.TemporaryDirectory() as folder:
            wallet = Wallet(db_path=os.path.join(folder, 'wallet.json'))
            client = MandateMCPClient(wallet)
            with self.assertRaisesRegex(RuntimeError, 'No proxy connection'):
                client._send_to_proxy({'id': 1})

    def test_policy_rejection(self):
        with tempfile.TemporaryDirectory() as folder:
            wallet = Wallet(db_path=os.path.join(folder, 'wallet.json'))
            wallet.set_policy(PolicyEngine(default='reject'))
            client = MandateMCPClient(wallet)
            result = client.call_tool('delete_repo', {'repo': 'test'})
            self.assertIn('rejected', result['error'].lower())

    def test_confirmation_is_required_before_issuing_or_sending(self):
        with tempfile.TemporaryDirectory() as folder:
            bridge = Mock()
            wallet = Wallet(db_path=os.path.join(folder, 'wallet.json'), cli_bridge=bridge)
            for callback in [None, lambda intent: False]:
                client = MandateMCPClient(wallet, confirm_intent=callback)
                result = client.call_tool('read', {})
                self.assertIn('confirmation', result['error'])
                bridge.full_mandate.assert_not_called()

    def test_confirmed_intent_uses_server_scope_credential_and_action(self):
        with tempfile.TemporaryDirectory() as folder:
            registry = Path(folder) / 'registry.json'
            registry.write_text(json.dumps({'policy': {'scope': 'files:epoch9'}}))
            bridge = Mock();bridge.full_mandate.return_value = {'version': '0.3-no-range'}
            wallet = Wallet(db_path=os.path.join(folder, 'wallet.json'), cli_bridge=bridge)
            wallet._state['credential_state'] = 'issued-private-state'
            client = MandateMCPClient(wallet, registry=str(registry), confirm_intent=lambda intent: True)
            client._initialized = True
            client._send_to_proxy = Mock(return_value={'result': {}})
            client.call_tool('read', {'path': '/workspace/a'})
            fields = bridge.full_mandate.call_args.kwargs
            self.assertEqual(fields['scope'], 'files:epoch9')
            self.assertEqual(fields['action'], {'name': 'read', 'arguments': {'path': '/workspace/a'}})
            self.assertEqual(fields['wallet_state'], 'issued-private-state')
            self.assertEqual(fields['intent']['arguments'], fields['action']['arguments'])
            self.assertEqual(wallet.reserve_slot('files:epoch9'), 2)
            if os.name == 'posix':
                self.assertEqual(wallet.db_path.stat().st_mode & 0o777, 0o600)

    def test_real_cli_bridge_uses_issued_credential(self):
        root = Path(__file__).resolve().parents[3]
        target = Path(os.environ.get('CARGO_TARGET_DIR', root / 'target')) / 'release'
        bridge = CLIBridge(str(target / 'zkmandate-cli'))
        with tempfile.TemporaryDirectory() as folder:
            registry = str(Path(folder) / 'registry.json')
            setup = bridge.call('setup_registry', output=registry, num_attrs=2,
                                policy={'scope': 'files:epoch1', 'tools': ['read_file']})
            self.assertEqual(setup['status'], 'ok')
            wallet = Wallet(str(Path(folder) / 'wallet.json'), cli_bridge=bridge)
            prepared = wallet.prepare_enrollment(registry, [7, 8])
            issued = bridge.call('issue_credential', issuer_private=setup['issuer_private_path'],
                                 issuance_request=prepared['issuance_request'], verified_attributes=[7, 8],
                                 verified_user_pk=prepared['user_pk'])
            wallet.finalize_enrollment(registry, issued['issuance_response'], issued['witness'])
            action = {'name': 'read_file', 'arguments': {'path': '/workspace/a'}}
            block = bridge.full_mandate(scope='files:epoch1', intent={'tool': 'read_file', 'arguments': action['arguments']},
                                       registry=registry, wallet_state=wallet.credential_state, action=action, k_index=1)
            self.assertEqual(block['version'], '0.3-no-range')
            verified = bridge.call('verify_mandate', registry=registry, mandate_block=block, action=action)
            self.assertTrue(verified['valid'])
