# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Exercise the standalone certificate verifier and integrity checks."""

from __future__ import annotations

import importlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from . import replay
else:
    replay = importlib.import_module(f"{__package__}.replay" if __package__ else "replay")


def _has_copyright_header(source: bytes) -> bool:
    first_lines = b"\n".join(source.split(b"\n", 16)[:16])
    return (
        b"Copyright" in first_lines and b"Meta Platforms, Inc. and affiliates" in first_lines
    )


class ReplayTest(unittest.TestCase):
    packaged_root: Path | None = None

    def setUp(self) -> None:
        source = self.packaged_root or Path(__file__).absolute().parent
        self.pin = replay.digest((source / replay.MANIFEST).read_bytes())
        manifest, self.original = replay.snapshot(source, self.pin)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name, blob in self.original.items():
            self.store(name, blob)
        self.store(replay.MANIFEST, manifest)

    def store(self, name: str, blob: bytes) -> None:
        path = self.root / name
        if path.parent != self.root:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.parent.chmod(0o755)
            path.parent.parent.chmod(0o755)
        path.write_bytes(blob)
        path.chmod(0o644)

    def repin(self, name: str, data: object) -> str:
        self.store(name, json.dumps(data).encode())
        rows = []
        for member in sorted(replay.FILES):
            blob = (self.root / member).read_bytes()
            rows.append(dict(path=member, bytes=len(blob), sha256=replay.digest(blob)))
        manifest = json.dumps(dict(schema=1, files=rows)).encode()
        self.store(replay.MANIFEST, manifest)
        return replay.digest(manifest)

    def test_exact_replay_repeats(self) -> None:
        a = replay.run(self.root, self.pin, "replay")
        self.assertEqual(a["files"], 11)
        self.assertEqual(a, replay.run(self.root, self.pin, "replay"))
        self.assertEqual(a["certificate"], json.loads(self.original[replay.REFERENCE]))
        self.assertEqual(replay.snapshot(self.root, self.pin)[1], self.original)

    def test_reference_is_not_a_producer_input(self) -> None:
        ref = json.loads(self.original[replay.REFERENCE]); ref["lower_bound"] = "1375/1"
        pin = self.repin(replay.REFERENCE, ref)
        replay.run(self.root, pin, "verify")
        with self.assertRaisesRegex(ValueError, "differs from the frozen report"):
            replay.run(self.root, pin, "replay")

    def test_repinned_invalid_dual_rejected(self) -> None:
        dual = json.loads(self.original["dual.json"])
        dual["w"][0][0] = dual["values"].index("0/1")
        pin = self.repin("dual.json", dual)
        replay.run(self.root, pin, "verify")
        with self.assertRaisesRegex(ValueError, "invalid truth weights"):
            replay.run(self.root, pin, "replay")

    def test_repinned_invalid_primal_rejected(self) -> None:
        primal = json.loads(self.original["primal.json"])
        primal["rows"][0][1] = primal["rows"][0][0]
        pin = self.repin("primal.json", primal)
        replay.run(self.root, pin, "verify")
        with self.assertRaisesRegex(ValueError, "invalid probability row"):
            replay.run(self.root, pin, "replay")

    def test_wrong_pin_and_changed_bytes(self) -> None:
        with self.assertRaisesRegex(ValueError, "trusted pin"):
            replay.snapshot(self.root, "0" * 64)
        self.store("dual.json", b"{}")
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            replay.snapshot(self.root, self.pin)

    def test_missing_unlisted_and_linked_members(self) -> None:
        link = self.root / "primal.json"
        link.unlink()
        with self.assertRaisesRegex(ValueError, "missing or undeclared"):
            replay.snapshot(self.root, self.pin)
        link.symlink_to("dual.json")
        with self.assertRaises(OSError):
            replay.snapshot(self.root, self.pin)
        link.unlink()
        self.store("primal.json", self.original["primal.json"])
        self.store("unlisted.txt", b"unexpected")
        with self.assertRaisesRegex(ValueError, "missing or undeclared"):
            replay.snapshot(self.root, self.pin)

    def test_mode_and_hardlink(self) -> None:
        path = self.root / "dual.json"
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "mode, link count"):
            replay.snapshot(self.root, self.pin)
        path.chmod(0o644)
        extra = Path(self.enterContext(tempfile.TemporaryDirectory())) / "alias"
        os.link(path, extra)
        with self.assertRaisesRegex(ValueError, "mode, link count"):
            replay.snapshot(self.root, self.pin)

    def test_duplicate_keys_and_manifest_traversal(self) -> None:
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            replay.decode(b'{"schema":1,"schema":1}')
        manifest = json.loads((self.root / replay.MANIFEST).read_bytes())
        manifest["files"][0]["path"] = "../dual.json"
        with self.assertRaisesRegex(ValueError, "invalid or duplicate"):
            replay.manifest_rows(json.dumps(manifest).encode())

    def test_packaged_sources_have_copyright(self) -> None:
        for name, source in self.original.items():
            if not name.endswith(".py"):
                continue
            with self.subTest(source=name):
                self.assertTrue(_has_copyright_header(source))
                first_line, _, rest = source.partition(b"\n")
                self.assertTrue(_has_copyright_header(b"\n" * 15 + source))
                for scenario, altered in (
                    (
                        "no Copyright",
                        first_line.replace(b"Copyright", b"Notice") + b"\n" + rest,
                    ),
                    ("wrong holder", b"# Copyright (c) Example Corp.\n" + rest),
                    ("line 17", b"\n" * 16 + source),
                ):
                    with self.subTest(scenario=scenario):
                        self.assertFalse(_has_copyright_header(altered))

    def test_reader_docs_are_verified(self) -> None:
        for name in ("CODE_OF_CONDUCT.md", "CONTRIBUTING.md", "LICENSE"):
            with self.subTest(name=name):
                doc = self.root / name
                original = doc.read_bytes()
                doc.write_bytes(original + b"\nchanged\n")
                with self.assertRaisesRegex(ValueError, f"manifest mismatch: {name}"):
                    replay.snapshot(self.root, self.pin)
                doc.unlink()
                with self.assertRaisesRegex(ValueError, "missing or undeclared"):
                    replay.snapshot(self.root, self.pin)
                doc.write_bytes(original)
        replay.snapshot(self.root, self.pin)
