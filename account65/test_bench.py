"""Fast checks on the archived comparison. No compiler or prover needed."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

root = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('bench', root/'bench.py')
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class Benchmark(unittest.TestCase):
    def setUp(self):
        def read(name):
            return json.loads((root/'logs/bench'/f'{name}.json').read_text())
        self.before, self.after, self.append = map(read, ['rotate', 'logic', 'append'])

    def test_layout_only(self):
        delta = bench.compare(self.before, self.after)
        self.assertEqual(delta['assigned'], -109175)
        self.assertNotIn('single_run_only', delta)
        self.assertEqual(self.append['headroom'], 107875)

    def test_all_positive_instances(self):
        changed=copy.deepcopy(self.after)
        changed['instances']['b-2']='0'*64
        with self.assertRaises(ValueError):
            bench.compare(self.before,changed)
        lowered=json.loads((root/'logs/bench/lowered.json').read_text())
        self.assertEqual(bench.compare(self.before,lowered)['assigned'],-8550)

    def test_mixups(self):
        with self.assertRaises(ValueError):
            bench.compare(self.before, self.append)
        for key in ['preimage_sha256', 'instance_sha256', 'cases', 'unexpected', 'instances']:
            with self.subTest(key=key), self.assertRaises(ValueError):
                bench.compare(self.before, dict(self.after, **{key: 'changed'}))

    def test_paired_stats(self):
        other = copy.deepcopy(self.before)
        other['proof']['peak_KiB'] += 3
        self.assertEqual(bench.compare(self.before,other)['single_run_only']['peak_KiB'], 3)
        other['proof']['environment'][3] = 'different CPU'
        with self.assertRaises(ValueError):
            bench.compare(self.before, other)


if __name__ == '__main__':
    unittest.main()
