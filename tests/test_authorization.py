"""Actual CLI -> proxy -> harmless echo backend regressions. Run with built release binaries."""
import copy
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')) / 'release'
CLI = TARGET / 'zkmandate-cli'
PROXY = TARGET / 'zkmandate-proxy'

def cli(command, **fields):
    result = subprocess.run([str(CLI)], input=json.dumps(dict(command=command, **fields)), text=True, capture_output=True, check=True, timeout=30)
    return json.loads(result.stdout)

def request(block, action=None, request_id=1):
    action = copy.deepcopy(action or {'name': 'read_file', 'arguments': {'path': '/workspace/a'}})
    return {'jsonrpc': '2.0', 'method': 'tools/call', 'id': request_id, 'params': dict(action, _meta={'zkmandate': block})}

class AuthorizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix='zkmandate-e2e-')
        cls.path = Path(cls.directory.name)
        cls.registry = str(cls.path / 'registry.json')
        cls.blocks_path = str(cls.path / 'blocks.json')
        cls.setup = cli('setup_e2e_batch', registry_out=cls.registry, mandates_out=cls.blocks_path,
                        count=8, num_attrs=2, scope='files:epoch1',
                        action={'name': 'read_file', 'arguments': {'path': '/workspace/a'}})
        assert cls.setup['status'] == 'ok', cls.setup
        cls.blocks = json.loads(Path(cls.blocks_path).read_text())
        cls.wallet = json.loads(Path(cls.setup['wallet_state_path']).read_text())['wallet_state']
        cls.action = {'name': 'read_file', 'arguments': {'path': '/workspace/a'}}

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def start(self):
        database = self.path / f'{self._testMethodName}.db'
        return subprocess.Popen([str(PROXY), '--backend-cmd', f'{sys.executable} {ROOT / "tests/echo_backend.py"}',
                                  '--registry', self.registry, '--db-path', str(database)],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)

    def send(self, process, payload):
        process.stdin.write(json.dumps(payload) + '\n')
        process.stdin.flush()
        return json.loads(process.stdout.readline())

    def run_requests(self, *requests):
        process = self.start()
        try:
            return [self.send(process, msg) for msg in requests]
        finally:
            process.stdin.close()
            process.wait(timeout=15)
            process.stdout.close()

    def test_authorized_request_reaches_backend(self):
        result, = self.run_requests(request(self.blocks[0]))
        self.assertEqual(result['result']['received'], self.action)

    def test_exact_replay_is_rejected(self):
        first, second = self.run_requests(request(self.blocks[0]), request(self.blocks[0], request_id=2))
        self.assertIn('result', first)
        self.assertIn('already consumed', second['error']['message'])

    def test_different_challenge_reuse_recovers_identity(self):
        changed = cli('full_mandate', registry=self.registry, wallet_state=self.wallet,
                      scope='files:epoch1', intent=self.blocks[0]['intent'], action=self.action, k_index=1)
        self.assertEqual(changed['status'], 'ok')
        first, second = self.run_requests(request(self.blocks[0]), request(changed['mandate_block'], request_id=2))
        self.assertIn('result', first)
        self.assertEqual(second['error']['data']['user_pk'], self.setup['user_pk'])

    def test_outer_nullifier_cannot_bypass_quota(self):
        bad = copy.deepcopy(self.blocks[0]);bad['nullifier'] = self.blocks[1]['nullifier']
        result, = self.run_requests(request(bad));self.assertIn('error', result)

    def test_outer_tag_cannot_be_substituted(self):
        bad = copy.deepcopy(self.blocks[0]);bad['slashing_tag'] = self.blocks[1]['slashing_tag']
        result, = self.run_requests(request(bad));self.assertIn('error', result)

    def test_outer_ciphertext_cannot_be_substituted(self):
        bad = copy.deepcopy(self.blocks[0]);bad['audit_ciphertext'] = self.blocks[1]['audit_ciphertext']
        result, = self.run_requests(request(bad));self.assertIn('error', result)

    def test_intent_cannot_be_replaced(self):
        bad = copy.deepcopy(self.blocks[0]);bad['intent'] = {'tool': 'delete_file'}
        result, = self.run_requests(request(bad));self.assertIn('error', result)

    def test_out_of_intent_action_is_rejected(self):
        bad = {'name': 'read_file', 'arguments': {'path': '/secret'}}
        result, = self.run_requests(request(self.blocks[0], bad));self.assertIn('error', result)

    def test_agent_key_cannot_be_replaced(self):
        bad = copy.deepcopy(self.blocks[0]);bad['agent_pk'] = self.blocks[1]['agent_pk']
        result, = self.run_requests(request(bad));self.assertIn('error', result)

    def test_scope_cannot_be_selected_to_reset_quota(self):
        result = cli('full_mandate', registry=self.registry, wallet_state=self.wallet,
                     scope='files:epoch2', intent=self.blocks[0]['intent'], action=self.action, k_index=1)
        self.assertEqual(result['status'], 'error')

    def test_issuer_rejects_self_asserted_role(self):
        attrs = [999, 1]
        prepared = cli('prepare_issuance', registry=self.registry, attributes=attrs)
        result = cli('issue_credential', issuer_private=self.setup['issuer_private_path'],
                     issuance_request=prepared['issuance_request'], verified_attributes=[0, 1],
                     verified_user_pk=prepared['user_pk'])
        self.assertEqual(result['status'], 'error')

    def test_malformed_request_does_not_kill_proxy(self):
        bad = request({})
        first, second = self.run_requests(bad, request(self.blocks[0], request_id=2))
        self.assertIn('error', first);self.assertIn('result', second)

    def test_null_request_id_gets_an_error_response(self):
        result, = self.run_requests(request({}, request_id=None))
        self.assertIsNone(result['id'])
        self.assertIn('error', result)

    def test_unsigned_request_is_rejected(self):
        msg = request(self.blocks[0]);del msg['params']['_meta']
        result, = self.run_requests(msg);self.assertIn('error', result)

    def test_registry_publishes_no_private_keys(self):
        reg = json.loads(Path(self.registry).read_text())
        self.assertNotIn('sk', reg['issuer']);self.assertNotIn('shares', reg['regulator'])
        if os.name == 'posix':
            self.assertEqual(Path(self.setup['issuer_private_path']).stat().st_mode & 0o777, 0o600)

    def test_same_challenge_different_signed_actions_are_rejected_without_opening(self):
        agent = cli('agent_keygen')
        unsigned = cli('create_mandate', registry=self.registry, wallet_state=self.wallet, scope='files:epoch1',
                       intent={'tool': 'read_file'}, action=self.action, agent_pk=agent['agent_pk'], k_index=9)
        self.assertEqual(unsigned['status'], 'ok', unsigned)
        other_action = {'name': 'read_file', 'arguments': {'path': '/workspace/b'}}
        signed = [cli('sign_request', mandate_block=unsigned['mandate_block'], action=action,
                      agent_seed=agent['agent_seed']) for action in [self.action, other_action]]
        first, second = self.run_requests(request(signed[0]['mandate_block']),
                                          request(signed[1]['mandate_block'], other_action, request_id=2))
        self.assertIn('result', first)
        self.assertIn('same challenge', second['error']['message'])
        self.assertNotIn('data', second['error'])

    def test_threshold_cli_recovers_only_with_distinct_valid_shares(self):
        audit = base64.b64decode(self.blocks[0]['audit_ciphertext'])
        c1, c2 = (base64.b64encode(audit[:48]).decode(), base64.b64encode(audit[48:]).decode())
        shares = []
        for index in [1, 3]:
            result = cli('decrypt_share', registry=self.registry,
                         share_file=f'{self.registry}.regulator-{index}.private.json', c1=c1)
            self.assertEqual(result['status'], 'ok', result)
            shares.append(result['decryption_share'])
        result = cli('recover_identity', registry=self.registry, c1=c1, c2=c2, decryption_shares=shares)
        self.assertEqual(result['user_pk'], self.setup['user_pk'])
        result = cli('recover_identity', registry=self.registry, c1=c1, c2=c2, decryption_shares=[shares[0]] * 2)
        self.assertEqual(result['status'], 'error')

    def test_unrelated_revocation_refreshes_wallet_witness(self):
        with tempfile.TemporaryDirectory(prefix='zkmandate-refresh-') as folder:
            registry = str(Path(folder) / 'registry.json')
            batch = cli('setup_e2e_batch', registry_out=registry, mandates_out=str(Path(folder) / 'blocks.json'),
                        num_attrs=2, count=1, scope='files:epoch1', action=self.action)
            self.assertEqual(batch['status'], 'ok')
            prepared = cli('prepare_issuance', registry=registry, attributes=[0, 1])
            issued = cli('issue_credential', issuer_private=batch['issuer_private_path'],
                         issuance_request=prepared['issuance_request'], verified_attributes=[0, 1],
                         verified_user_pk=prepared['user_pk'])
            self.assertEqual(issued['status'], 'ok')
            revoked = cli('revoke_user', issuer_private=batch['issuer_private_path'], user_pk=prepared['user_pk'])
            wallet = json.loads(Path(batch['wallet_state_path']).read_text())['wallet_state']
            refreshed = cli('refresh_witness', registry=registry, wallet_state=wallet,
                            revocation_updates=revoked['revocation_updates'])
            self.assertEqual(refreshed['status'], 'ok', refreshed)
            generated = cli('full_mandate', registry=registry, wallet_state=refreshed['wallet_state'], scope='files:epoch1',
                            intent=self.blocks[0]['intent'], action=self.action, k_index=2)
            self.assertEqual(generated['status'], 'ok', generated)
            verified = cli('verify_mandate', registry=registry, mandate_block=generated['mandate_block'], action=self.action)
            self.assertTrue(verified['valid'])

    def test_z_revocation_is_reloaded_by_running_proxy(self):
        process = self.start()
        try:
            self.assertIn('result', self.send(process, request(self.blocks[0])))
            revoked = cli('revoke_user', issuer_private=self.setup['issuer_private_path'], user_pk=self.setup['user_pk'])
            self.assertEqual(revoked['status'], 'ok')
            self.assertIn('error', self.send(process, request(self.blocks[1], request_id=2)))
            generated = cli('full_mandate', registry=self.registry, wallet_state=self.wallet, scope='files:epoch1',
                            intent=self.blocks[0]['intent'], action=self.action, k_index=3)
            self.assertEqual(generated['status'], 'error')
        finally:
            process.stdin.close();process.wait(timeout=15);process.stdout.close()

if __name__ == '__main__':
    unittest.main(verbosity=2)
