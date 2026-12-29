"""Offline signature, key separation, tamper and reproducibility regression checks."""

import tempfile
import unittest
import zipfile
from pathlib import Path

from conformance import OUT, ROOT, call
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from evidence import make


class EvidenceTests(unittest.TestCase):
    def test_roundtrip(self):
        import evidence

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            self.addCleanup(setattr, evidence, "OUT", OUT)
            evidence.OUT = folder
            import shutil

            shutil.copytree(OUT / "packed", folder / "packed")
            shutil.copy(OUT / "report.json", folder)
            key = Ed25519PrivateKey.generate()
            make(key, True)
            first = (folder / "review.zip").read_bytes()
            make(key, True)
            self.assertEqual(first, (folder / "review.zip").read_bytes())
            with zipfile.ZipFile(folder / "review.zip") as archive:
                archive.extractall(folder / "review")
            command = [
                "node",
                ROOT / "tools/verify.mjs",
                folder / "review",
                folder / "public.pem",
            ]
            with self.assertRaises(RuntimeError):
                call(*command)
            command.append("--allow-test-key")
            call(*command)
            with (folder / "review/report.json").open("ab") as f:
                f.write(b" ")
            with self.assertRaises(RuntimeError):
                call(*command)


if __name__ == "__main__":
    unittest.main()
