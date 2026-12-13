# SPDX-License-Identifier: MIT
"""Exercise the post-switch readiness check with a simulated systemd journal."""
import json
import pathlib
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from aurora_speaker_upgrade import upgrade as up


UNIT = "speakerguardd-v2.service"
INVOCATION = "ab" * 16
ACTIVE = f"MainPID=1234\nActiveState=active\nInvocationID={INVOCATION}\n"
GRANT = "protection granted"
READY = "protection ready: every check holds, granted while a stream plays"
IDLE = "protection ready: every check holds; the protect stage idles until a stream starts"


class SupervisorReady(unittest.TestCase):
    def check(self, *messages, state=ACTIVE, after=None, rc=0, raw=None, **source):
        fields = {"_SYSTEMD_UNIT": UNIT, "_SYSTEMD_INVOCATION_ID": INVOCATION, "_PID": "1234"}
        states = iter((state, after if after is not None else state))

        def control(*args):
            self.assertEqual(args[0], "show")
            self.assertIn(UNIT, args)
            return subprocess.CompletedProcess(args, 0, next(states), "")

        def journal(argv, **kw):
            self.assertEqual(argv[0], "journalctl")
            self.assertNotIn("-k", argv)
            self.assertIn("json", argv)
            self.assertIn("-b", argv)
            for key, value in fields.items():
                self.assertIn(f"{key}={value}", argv)
            if isinstance(raw, Exception):
                raise raw
            lines = (json.dumps({**fields, **source, "MESSAGE": m}) for m in messages)
            return subprocess.CompletedProcess(argv, rc, raw if raw is not None else "\n".join(lines), "")

        with mock.patch.object(up, "systemctl", side_effect=control), \
                mock.patch.object(up, "run", side_effect=journal), \
                mock.patch.object(up.time, "monotonic", side_effect=[0, 0, 2]), \
                mock.patch.object(up.time, "sleep"):
            return up.wait_v2_granted(UNIT, wait=1)

    def test_supervisor_can_be_ready_without_a_stream(self):
        for line in (READY, IDLE, GRANT):
            with self.subTest(line=line):
                self.assertTrue(self.check("not granting: checking", line))

    def test_diagnostics_after_a_grant(self):
        self.assertTrue(self.check(
            GRANT, "sense binding offered: the engine's sense input is the one the self-check proved",
            "engine sense binding: bound to the LSID companion (its release gates still apply)",
            "wake: the first 48 frames (1.0 ms) held until the amps played; 0 frames over capacity since start"))

    def test_unreadable_evidence(self):
        for raw in ("{", "[]", "{}", FileNotFoundError(), subprocess.TimeoutExpired("journalctl", 5)):
            with self.subTest(raw=raw):
                self.assertFalse(self.check(raw=raw))
        self.assertFalse(self.check(GRANT, None))

    def test_no_substrings_or_kernel_grants(self):
        for line in ("not granted", "granted=0", "not granting: granted, but the ceiling is wrong",
                     "Speaker protection granted (1 speaker start refused before)", "protection ready",
                     "nothing plays: protection released, granted again when a stream starts",
                     "unexpected\nprotection granted", "protection granted yesterday"):
            with self.subTest(line=line):
                self.assertFalse(self.check(line))

    def test_later_failure_invalidates_the_evidence(self):
        for line in ("lease lapsed; re-qualifying", "not granting: invalid wiring",
                     "amp fault, protection withdrawn until restart: thermal", "protection released: stale",
                     "sense binding withdrawn"):
            with self.subTest(line=line):
                self.assertFalse(self.check(READY, line))

    def test_the_same_active_invocation_must_report_readiness(self):
        for source in ({"_SYSTEMD_UNIT": "speakerguardd-v2-selfcheck.service"},
                       {"_SYSTEMD_INVOCATION_ID": "cd" * 16}, {"_PID": "1235"}):
            with self.subTest(source=source):
                self.assertFalse(self.check(GRANT, **source))
        self.assertFalse(self.check(GRANT, rc=1))
        self.assertFalse(self.check())

    def test_inactive_missing_or_changed_identity(self):
        for bad in ("", ACTIVE.replace("active", "inactive"), ACTIVE.replace("1234", "0"),
                    ACTIVE.replace(INVOCATION, "0" * 32), ACTIVE.replace(INVOCATION, "bad")):
            with self.subTest(state=bad):
                self.assertFalse(self.check(READY, state=bad))
        for changed in (ACTIVE.replace("active", "inactive"), ACTIVE.replace(INVOCATION, "cd" * 16),
                        ACTIVE.replace("1234", "1235")):
            with self.subTest(after=changed):
                self.assertFalse(self.check(READY, after=changed))


if __name__ == "__main__":
    unittest.main()
