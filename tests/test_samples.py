"""The three sample sets find exactly what their EXPECTED.md answer keys say."""
import os
import re
import tempfile
import unittest

from garita import cli

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")


def answer_key(name):
    with open(os.path.join(ROOT, name, "EXPECTED.md"), encoding="utf-8") as fh:
        rows = re.findall(r"^\| (Alert|Lead|Context|Authorized) \| ([0-9.]+) \|", fh.read(), re.M)
    return {src: tier.lower() for tier, src in rows}


class Samples(unittest.TestCase):
    def check(self, name):
        with tempfile.TemporaryDirectory() as out:
            result = cli.analyze([os.path.join(ROOT, name)], out, quiet=True)
        found = {s["source"]: s["tier"] for s in result["sources"]}
        self.assertEqual(found, answer_key(name))

    def test_small(self):
        self.check("small")

    def test_medium(self):
        self.check("medium")

    def test_large(self):
        self.check("large")
