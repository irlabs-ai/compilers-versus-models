"""Offline regressions for scoring, cohort-wide replay and archive validation."""

import hashlib
from pathlib import Path
import random
import struct
import tempfile
import unittest
from unittest.mock import patch

import behavior_check as checker
from behavior_cases import generate, searches, trace_block
import native


class BehavioralArchive(unittest.TestCase):
    def test_each_workload_reconstructs_both_seeded_banks(self):
        for work in checker.ROOT.joinpath('workloads').iterdir():
            if not work.is_dir():
                continue
            with self.subTest(work=work.name):
                first = list(generate(work.name, 5489))
                second = list(generate(work.name, 9719))
                self.assertTrue(first and second)
                self.assertEqual(first, list(generate(work.name, 5489)))
                self.assertNotEqual(first, second)

    def test_relabeling_preserves_rank(self):
        rows = list(searches(random.Random(13)))
        for original, mapped in zip(rows[::2], rows[1::2]):
            self.assertEqual(original[1], mapped[1])
            for data, answers in (original, mapped):
                n, q, _ = struct.unpack_from('<III', data)
                table = struct.unpack_from(f'<{n}H', data, 12)
                keys = struct.unpack_from(f'<{q}H', data, 12+2*n)
                for key, result in zip(keys, struct.unpack(f'<{q}i', answers)):
                    rank = sum(value < key for value in table)
                    self.assertEqual(result, rank if key in table else -rank-1)

    def test_large_block_matrix(self):
        rows = list(generate('bzip2', 91))
        shapes = [(struct.unpack_from('<I', data)[0], len(set(data[8:8+struct.unpack_from('<I', data)[0]])))
                  for data, _ in rows]
        for size in (4095, 4096, 4097, 8192):
            for alphabet in (2, 96, 97, 128, 256):
                self.assertEqual(shapes.count((size, alphabet)), 3)
        self.assertEqual(sum(trace_block(data) for data, _ in rows), 12)

    def test_resume_and_shared_witness(self):
        # Exercise the genuine writer and offline verifier with synthetic native transcripts.
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            (run/'comparison').mkdir()
            labels = ['O0', 'O3', 'sol-1', 'terra-1']
            cases = [[(b'a', b'A'), (b'b', b'B'), (b'c', b'C')]]
            def fake_subject(run, work, arm, dest, build):
                return arm, {'target_sha256': arm, 'executable_sha256': arm}
            def fake_execute(arm, data):
                actual = data.upper()
                if arm in labels[2:]:
                    actual = actual.replace(b'B', b'!')
                return actual, {'returncode': 0, 'stderr': '', 'elapsed_ns': 10000,
                                'bytes': len(actual), 'sha256': hashlib.sha256(actual).hexdigest()}
            with (patch.object(checker, 'inputs', return_value=cases),
                  patch.object(checker, 'roster', side_effect=lambda r,w,p: labels[:2] if p else labels),
                  patch.object(checker, 'subject', side_effect=fake_subject),
                  patch('run.execute', side_effect=fake_execute) as execute):
                checker.freeze(run, 'adler32')
                seed = native.load(run/'behavior/seeds.json')['score']
                folder = checker.phase_dir(run, 'score')
                results = checker.run_set(run, 'adler32', folder, 'score', seed)
                for label in labels[2:]:
                    self.assertFalse(results[label]['passed'])
                    self.assertEqual(results[label]['witnesses'], ['witness-sol-1', 'witness-terra-1'])
                saved = native.load(folder/'observations.json')
                self.assertEqual(saved['witnesses']['sol-1']['first']['cases'], 1)
                execute.reset_mock()
                checker.freeze(run, 'adler32')
                self.assertEqual(checker.run_set(run, 'adler32', folder, 'score', seed), results)
                execute.assert_not_called()
                saved['batches'][0]['arms']['sol-1']['passed'] = True
                native.dump(folder/'observations.json', saved)
                with self.assertRaisesRegex(ValueError, 'behavior observation'):
                    checker.verify_set(run, 'adler32', folder, seed)

    def test_missing_trace_opens_reserve_for_the_workload(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            self.assertTrue(checker.challenge_needed(run))
            (run/'traces').mkdir()
            path = run/'traces/summary.json'
            arms = {a: {'unreached_changed_offsets': []} for a in ('sol-1', 'terra-1')}
            native.dump(path, {'arms': arms})
            self.assertFalse(checker.challenge_needed(run))
            arms['terra-1']['unreached_changed_offsets'].append(12)
            native.dump(path, {'arms': arms})
            self.assertTrue(checker.challenge_needed(run))


if __name__ == '__main__':
    unittest.main()
