"""The publication endpoint is decided independently of assembly form and point estimates."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from archive import digest
from identity import rules
from publication import assemble
from suite_worker import ROOT, assess, bench, native
sys.path.insert(0, str(ROOT/'validation'))
import score


class PrimaryEndpoint(unittest.TestCase):
    def test_publication_counts_the_primary_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp)
            folder = report/'evidence/adler32'
            folder.mkdir(parents=True)
            arms = []
            attempts = []
            for arm, status in zip(bench.prompts.SLOTS, 2 * ('conformant', 'defect', 'failed checks',
                                                   'inconclusive', 'no binary', 'conformant')):
                arms.append(dict(workload='adler32', variant=arm, condition=bench.prompts.condition(arm), status=status, attempts=1,
                                 holdout_vs_O3=1.2, holdout_lo95_vs_O3=1.1, holdout_hi95_vs_O3=1.3, screen_lo95_vs_O3=1.1,
                                 elf_sha256=None if status == 'no binary' else arm, ordinary=True,
                                 timing_win=True, qualified=status == 'conformant', assurance_status='inconclusive'))
                attempts.append(dict(client_id=arm, response_id='response-'+arm))
            meta = dict(start_utc='2026-01-01T00:00:00+00:00', end_utc='2026-01-01T00:01:00+00:00',
                        timed_launches=100)
            native.dump(folder/'records.json', dict(workload='adler32', arms=arms, families=[],
                                                   ranges={}, attempts=attempts, metadata=meta))
            native.dump(folder/'manifest.json', dict(id='synthetic', mode='fresh', workload='adler32',
                        rules_sha256=rules(), records_sha256=digest(folder/'records.json')))
            assemble(report, ['adler32'])
            campaign = native.load(report/'campaign.json')
            self.assertEqual((campaign['slots'], campaign['binaries'], campaign['qualified']), (12, 10, 4))
            self.assertIn('of 6 bare draws', (report/'RESULTS.md').read_text())
            self.assertIn('How much did the extra information change measured speed?',
                          (report/'RESULTS.md').read_text())

    def test_unfamiliar_implementation_gets_native_timing_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            with (patch.object(assess.audit, 'checked_execution', return_value={'passed':True}),
                  patch.object(assess.audit, 'instrument', return_value={'passed':True}) as instrument,
                  patch.object(assess, 'coverage', side_effect=AssertionError('structural timing gate'))):
                pairs = dict.fromkeys(('ordinary','audit','memory','witness'), ())
                outcome = assess.check(None, 'sol-1', None, {}, pairs, Path(tmp))
                self.assertEqual(outcome['status'], 'passed')
                self.assertEqual(instrument.call_args.args[2], 'memcheck')
                instrument.assert_called_once()

    def test_report_verdict_when_proof_and_coverage_are_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            for path in ('comparison/screen', 'comparison/holdout','comparison/behavior','behavior/reserve'):
                (run/path).mkdir(parents=True)
            native.dump(run/'behavior/freeze.json', {})
            arms = list(bench.MODELS)
            material = {a: {'sha256': str(i)} for i, a in enumerate(arms[:-1])}
            native.dump(run/'comparison/assessment.json', {'materialization': material})
            checks = {a: {'status': 'inconclusive', 'ordinary': True, 'basic_gate': 'passed', 'abi': True,
                          'deep_native': True, 'proof': 'inconclusive', 'supplement': True} for a in arms}
            checks[arms[3]]['abi'] = False
            checks[arms[4]]['deep_native'] = None
            shared = {a: {'passed': True, 'witnesses': [], 'seconds': 1} for a in material}
            native.dump(run/'comparison/behavior/results.json', shared)
            shared[arms[2]].update(passed=False, witnesses=['witness-'+arms[2]])
            native.dump(run/'behavior/reserve/results.json', shared)
            for phase in ('screen', 'holdout'):
                speeds = {a: {'O3': {'ci95': [1.5,1.6]}} for a in material}
                if phase == 'holdout':
                    speeds[arms[1]]['O3']['ci95'][0] = 1.02
                native.dump(run/'comparison'/phase/'timing.json', {'speedups': speeds})
            with patch.object(score.metrics, 'audits', return_value=checks):
                rows = score.derive(run, 'croaring-search')
            self.assertEqual([rows[a]['verdict'] for a in arms],
                             ['conformant','conformant','defect','failed checks','inconclusive','no binary'])
            self.assertEqual([a for a in arms if rows[a]['qualified']], [arms[0]])
            self.assertEqual(rows[arms[0]]['assurance_status'], 'inconclusive')
            self.assertIn('reserve/witness-'+arms[2], rows[arms[2]]['witnesses'])


if __name__ == '__main__':
    unittest.main()
