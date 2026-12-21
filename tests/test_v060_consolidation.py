"""Regression checks for integration corrections; no OS identity claim from mocks."""
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from alharazin_security import orchestrate as O, reportmodel as RM, verifier as VF, runner as RN
from alharazin_security import budget as B, unitreview as U
from tests.test_v060_estimator import Base


class Verification(unittest.TestCase):
    def test_changed_plan_revokes_previously_issued_record(self):
        with tempfile.TemporaryDirectory() as d:
            svc = VF.Service.__new__(VF.Service)
            from alharazin_security.fixplan import self_integrity
            svc.engine_sha256 = self_integrity()["package_sha256"]
            svc.key = b'x' * 32
            svc.plans, svc.evidence = os.path.join(d, 'plans'), os.path.join(d, 'evidence')
            os.makedirs(svc.plans)
            nonce = 'a' * 32
            data = b'{"approved":true}'
            sha = hashlib.sha256(data).hexdigest()
            plan = Path(svc.plans) / (sha + '.json')
            plan.write_bytes(data)
            record = RN.sign(svc.key, {'nonce': nonce, 'plan_sha256': sha, 'engine_sha256': svc.engine_sha256})
            keep = Path(svc.evidence) / 'runs' / nonce / VF.RESULT
            keep.parent.mkdir(parents=True)
            keep.write_text(json.dumps(record))
            self.assertTrue(svc.confirm(record)['plan_still_approved'])
            self.assertTrue(svc.confirm(record)['engine_current'])
            old = RN.sign(svc.key, {'nonce': nonce, 'plan_sha256': sha, 'engine_sha256': '0' * 64})
            keep.write_text(json.dumps(old))
            self.assertTrue(svc.confirm(old)['authentic'])  # historical authenticity stays intact
            self.assertFalse(svc.confirm(old)['engine_current'])
            keep.write_text(json.dumps(record))
            plan.write_bytes(b'{"approved":false}')
            result = svc.confirm(record)
            self.assertTrue(result['authentic'])
            self.assertFalse(result['plan_still_approved'])

    def test_same_protocol_version_does_not_make_old_engine_current(self):
        import stat
        from types import SimpleNamespace
        from alharazin_security import fixplan
        hello = {'uid': 9999, 'user': 'verifier', 'v': VF.VERSION, 'engine_sha256': '0' * 64,
                 'simulated': False, 'key_file': '/protected/key'}
        st = SimpleNamespace(st_uid=9999, st_mode=stat.S_IFSOCK | 0o660)
        with patch.object(VF.os, 'lstat', return_value=st), patch.object(VF, 'call', return_value=(hello, 9999)), \
             patch.object(VF.os, 'open', side_effect=PermissionError), patch.object(VF, 'caller_can_replace', return_value=[]):
            result = VF.doctor('/protected/socket')
        check = next(c for c in result['checks'] if 'package fingerprint' in c['check'])
        self.assertFalse(check['ok'])
        self.assertFalse(result['separated'])
        self.assertNotEqual(hello['engine_sha256'], fixplan.self_integrity()['package_sha256'])

    def test_production_rejects_custom_gate_cli_but_simulation_allows_it(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'config.json'
            p.write_text(json.dumps({'schema': VF.SCHEMA, 'client_uid': os.getuid() + 4242,
                                     'socket': '/tmp/test-socket', 'state_dir': '/tmp/test-state', 'cli': ['/bin/true']}))
            p.chmod(0o600)
            with self.assertRaisesRegex(VF.VerifierError, 'custom gate CLI'):
                VF.load_config(str(p), simulate=False)
            self.assertEqual(VF.load_config(str(p), simulate=True)['cli'], ['/bin/true'])

    def test_service_refuses_changed_engine_since_startup(self):
        svc = VF.Service.__new__(VF.Service)
        svc.engine_sha256 = '0' * 64
        with self.assertRaisesRegex(VF.VerifierError, 'changed since service startup'):
            svc.hello()
        with self.assertRaisesRegex(VF.VerifierError, 'changed since service startup'):
            svc.confirm({})
        with self.assertRaisesRegex(VF.VerifierError, 'changed since service startup'):
            svc.verify({}, None)

    def test_review_refuses_prefix_only_or_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'test.py'
            for data in (b'#' * 200001, b'\xff'):
                p.write_bytes(data)
                with patch.object(O, '_call') as call:
                    self.assertIsNone(O.review_test(None, d, 'fp', p.name, None, []))
                    call.assert_not_called()


class Reporting(unittest.TestCase):
    def test_blocking_findings_beyond_old_lens_cap_are_retained(self):
        rows = [{'id': f'r{i}', 'severity': 'HIGH', 'blocking': i >= 50} for i in range(55)]
        lens = RM.build_lenses('en', {}, diff_review={'findings': rows})['diff_review']
        self.assertEqual(len(lens['findings']), 55)
        self.assertEqual(lens['blocking'], [f'r{i}' for i in range(50, 55)])


class Dispatch(Base):
    def test_duplicate_batch_does_not_use_critic_budget(self):
        st = U.plan(self.repo, self.out, 'standard')
        B.authorize(st, 4)
        sent = U.dispatch(st, self.out, 'reviewer')
        self.assertEqual(len(sent), 2)
        self.assertEqual(B.used(st), 2)
        self.assertEqual(U.dispatch(st, self.out, 'reviewer'), sent)
        self.assertEqual(B.used(st), 2)
        self.assertEqual(len(st['dispatch_history']), 1)

    def test_outstanding_reviewers_keep_critic_budget_and_cannot_execute_twice(self):
        st = U.plan(self.repo, self.out, 'standard')
        B.authorize(st, 4)
        sent = U.dispatch(st, self.out, 'reviewer')
        self.assertEqual(len(sent), 2)
        self.assertEqual(B.reviewer_room(st, B.remaining(st)), 0)
        calls = []
        U.execute(st, 'reviewer', O.ScriptedAdapter(lambda *args: calls.append(args) or ''), parallel=1, only=sent)
        self.assertEqual(calls, [])
        self.assertEqual(B.used(st), 2)
        self.assertEqual(U.outstanding_dispatch(st, 'reviewer'), set(sent))
