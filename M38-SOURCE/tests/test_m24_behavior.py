"""Compare the compiled production scorer with an independent set-based reference."""
import ctypes as c
import random
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Minute(c.Structure):
    _fields_ = [('minute', c.c_uint64), ('bits', (c.c_uint64 * 2) * 2)]


class Reading(c.Structure):
    _fields_ = [('minute', c.c_uint64), ('state', c.c_uint32), ('samples', c.c_uint32),
                ('flags', c.c_uint32), ('observed', c.c_uint32 * 2),
                ('median', c.c_uint32 * 2), ('threshold', c.c_uint32 * 2)]


def reference(history, minute):
    if minute not in history:
        return (0, 0, 0, 0, [0, 0], [0, 0], [0, 0])
    previous = [history[t] for t in range(minute - 8, minute) if t in history]
    n = len(previous)
    current = [len(feature) for feature in history[minute]]
    centers, thresholds, flags = [0, 0], [0, 0], 0
    if n >= 6:
        for f in [0, 1]:
            vals = sorted(len(x[f]) for x in previous)
            center = centers[f] = vals[n // 2]
            mad = sorted(abs(x - center) for x in vals)[n // 2]
            thresholds[f] = center + max(center, [12, 6][f], 6 * mad)
            if current[f] >= thresholds[f]:
                flags |= 1 << f
    return (minute, 1 if n < 6 else (3 if flags else 2), n, flags, current, centers, thresholds)


class CompiledModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        so = Path(cls.tmp.name) / 'model.so'
        subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O2', '-shared',
                        '-fPIC', str(ROOT/'src/behavior_model.c'), '-o', str(so)], check=True)
        cls.lib = c.CDLL(str(so))
        cls.lib.aegis_behavior_observe.argtypes = [c.POINTER(Minute), c.c_uint64, c.c_uint64, c.c_uint8, c.c_uint8]
        cls.lib.aegis_behavior_read.argtypes = [c.POINTER(Minute), c.c_uint64, c.POINTER(Reading)]
        cls.lib.aegis_behavior_read.restype = cls.lib.aegis_behavior_observe.restype = None

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_randomized_ring_replay(self):
        rng = random.Random(2406)
        bins = (Minute * 10)()
        history = {}
        self.assertEqual((c.sizeof(Minute), c.sizeof(Reading)), (40, 48))
        for minute in range(1000, 11000):
            if rng.random() > 0.16:
                for _ in range(rng.randrange(1, 28)):
                    time = minute * 60 + 5
                    timestamp = time - rng.choice([0, 0, 0, 0, 10, 60, 61, -1])
                    flow, peer = rng.randrange(256), rng.randrange(256)
                    self.lib.aegis_behavior_observe(bins, timestamp, time, flow, peer)
                    if 0 <= time - timestamp <= 60:
                        record = history.setdefault(timestamp // 60, [set(), set()])
                        record[0].add(flow % 128)
                        record[1].add(peer % 128)
            curr, prev = reference(history, minute), reference(history, minute - 1)
            want = prev if curr[1] == 0 or (prev[1] == 3 and curr[1] != 3) else curr
            r = Reading()
            self.lib.aegis_behavior_read(bins, minute * 60 + 5, c.byref(r))
            actual = (r.minute, r.state, r.samples, r.flags, list(r.observed), list(r.median), list(r.threshold))
            self.assertEqual(actual, want, f'minute {minute}')
            history.pop(minute - 10, None)

    def test_all_served_assets_on_both_frontends(self):
        from html.parser import HTMLParser
        class Assets(HTMLParser):
            def handle_starttag(self, tag, attrs):
                attr = dict(attrs)
                if tag == 'script' or (tag == 'link' and attr.get('rel') == 'stylesheet'):
                    paths.append(attr.get('src') or attr['href'])
        paths = []
        Assets().feed((ROOT/'web/index.html').read_text())
        self.assertIn('/behavior-ui.js', paths)
        for source in ['src/server.rs', 'src/frontend.rs']:
            router = (ROOT/source).read_text()
            for path in paths:
                self.assertIn(f'"{path}"', router)
                self.assertIn(f'include_str!("../web{path}")', router)

if __name__ == '__main__':
    unittest.main()
