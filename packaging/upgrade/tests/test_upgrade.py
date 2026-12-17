# SPDX-License-Identifier: MIT
import base64, contextlib, hashlib, json, os, plistlib, struct, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from aurora_speaker_upgrade import collect  # noqa: E402
from aurora_speaker_upgrade.asahi_firmware import aea_ro  # noqa: E402


def fixture(name):
    with open(os.path.join(HERE, "fixtures", name)) as f:
        return json.load(f)


def b64(s):
    return base64.b64decode(s)


class Bytes:
    def __init__(self, data):
        self.data, self.size = data, len(data)

    def get(self, off, n):
        assert 0 <= off and off + n <= self.size
        return self.data[off:off + n]


class GoVectors(unittest.TestCase):
    """The primitives against the pinned Go reference's vectors (the same the
    installer's Swift port is checked against)."""

    def setUp(self):
        self.v = fixture("go-vectors.json")

    def test_unwrap(self):
        v = self.v
        md = {"com.apple.wkms.fcs-response": json.dumps({"enc-request": v["enc"], "wrapped-key": v["wrapped"]}).encode()}
        self.assertEqual(aea_ro.unwrap(md, v["pem"].encode()), b64(v["key"]))
        w = bytearray(b64(v["wrapped"]))
        w[0] ^= 1
        md = {"com.apple.wkms.fcs-response": json.dumps({"enc-request": v["enc"],
                                                          "wrapped-key": base64.b64encode(bytes(w)).decode()}).encode()}
        with self.assertRaises(aea_ro.AeaError):
            aea_ro.unwrap(md, v["pem"].encode())

    def test_ctr_hkdf_mac(self):
        v = self.v
        m, c, p = b64(v["material"]), b64(v["ciphertext"]), b64(v["plain"])
        self.assertEqual(aea_ro.ctr(m, c), p)
        self.assertEqual(aea_ro.derive(b64(v["key"]), b"salt", b"AEA_RHEK", 80), b64(v["hkdf"]))
        mac = bytes.fromhex(v["mac"])
        aea_ro.check_mac(m, c, b"metadata", mac)
        with self.assertRaises(aea_ro.AeaError):
            aea_ro.check_mac(m, p, b"metadata", mac)
        with self.assertRaises(aea_ro.AeaError):
            aea_ro.check_mac(m, c, b"", mac)

    def test_key_url(self):
        ok = "https://wkms-public.apple.com/fcs-keys/" + "A" * 43 + "="
        self.assertEqual(aea_ro.key_url(ok), ok)
        for bad in (ok.replace("https", "http"), ok.replace("wkms-public.apple.com", "example.com"),
                    ok + "?x=1", "https://wkms-public.apple.com/other/" + "A" * 43 + "="):
            with self.assertRaises(aea_ro.AeaError):
                aea_ro.key_url(bad)


class GoArchive(unittest.TestCase):
    def setUp(self):
        f = fixture("go-aea.json")
        recs = sorted(f["records"], key=lambda r: r["record"]["offset"])
        self.data = b"".join(b64(r["data"]) for r in recs)
        self.f = f

    @unittest.skipUnless(aea_ro.have_lzfse(), "no liblzfse (its segment is LZFSE)")
    def test_decode(self):
        a = aea_ro.Archive(Bytes(self.data), archive_key=b64(self.f["key"]))
        self.assertEqual(a.size, len(b64(self.f["plain"])))
        self.assertEqual(a.pread(a.size, 0), b64(self.f["plain"]))
        self.assertEqual(a.pread(10, 100), b64(self.f["plain"])[100:110])

    def test_every_byte_is_authenticated(self):
        # Authentication fails before any decompression, so this needs no
        # LZFSE decoder.
        for off in (len(self.data) - 1, 200, 5000, len(self.data) - 50):
            d = bytearray(self.data)
            d[off] ^= 1
            with self.assertRaises(aea_ro.AeaError):
                a = aea_ro.Archive(Bytes(bytes(d)), archive_key=b64(self.f["key"]))
                a.pread(a.size, 0)


class SpeakerId(unittest.TestCase):
    def test_selects(self):
        per_vendor = plistlib.dumps({"AID9": {"Built-in Speaker": [{"Selector": "spid", "Value": 3}]}})
        neutral = plistlib.dumps({"AID13": {"Built-in Speaker": [{"Selector": "hwid", "Value": 1}]}})
        self.assertTrue(collect.selects_by_speaker_id(per_vendor))
        self.assertFalse(collect.selects_by_speaker_id(neutral))

    def test_selects_deeply_nested_without_recursion_error(self):
        from unittest import mock
        depth = sys.getrecursionlimit() + 500
        deep_true = {"Selector": "spid", "Value": 1}
        deep_false = {"Selector": "hwid", "Value": 1}
        for _ in range(depth):
            deep_true = {"next": [deep_true]}
            deep_false = {"next": [deep_false]}
        with mock.patch.object(collect.plistlib, "loads", return_value=deep_true):
            self.assertTrue(collect.selects_by_speaker_id(b"ignored"))
        with mock.patch.object(collect.plistlib, "loads", return_value=deep_false):
            self.assertFalse(collect.selects_by_speaker_id(b"ignored"))

    def test_chosen(self):
        p = os.path.join(HERE, "spid.bin")
        try:
            with open(p, "wb") as f:
                f.write(struct.pack(">I", 3))
            self.assertEqual(collect.chosen_speaker_id(p), 3)
            with open(p, "wb") as f:
                f.write(b"\0\0")
            self.assertIsNone(collect.chosen_speaker_id(p))
        finally:
            os.unlink(p)
        self.assertIsNone(collect.chosen_speaker_id(p))

    def test_chosen_legacy_name(self):
        # LEGACY-ASAHI(2027-02-28): aura before the rename writes only asahi,speaker-id.
        with tempfile.TemporaryDirectory() as d:
            new, old = os.path.join(d, "aurora,speaker-id"), os.path.join(d, "asahi,speaker-id")
            self.assertIsNone(collect.chosen_speaker_id(new))
            with open(old, "wb") as f:
                f.write(struct.pack(">I", 5))
            self.assertEqual(collect.chosen_speaker_id(new), 5)
            with open(new, "wb") as f:
                f.write(struct.pack(">I", 3))
            self.assertEqual(collect.chosen_speaker_id(new), 3)
            # Only the aurora name falls back.
            self.assertIsNone(collect.chosen_speaker_id(os.path.join(d, "other")))

    def test_invalid_strap_is_no_speaker_id(self):
        # aura#121 publishes 65535 for an invalid strap read (macOS semantics):
        # exactly like a missing ID, never a vendor index.
        p = os.path.join(HERE, "spid-invalid.bin")
        try:
            with open(p, "wb") as f:
                f.write(struct.pack(">I", 0xFFFF))
            self.assertIsNone(collect.chosen_speaker_id(p))
        finally:
            os.unlink(p)
        self.assertFalse(collect.valid_speaker_id(65535))
        self.assertFalse(collect.valid_speaker_id(None))
        self.assertTrue(collect.valid_speaker_id(0))
        self.assertTrue(collect.valid_speaker_id(3))

    def test_invalid_strap_falls_back_then_refuses(self):
        import tempfile
        from aurora_speaker_upgrade import upgrade
        from aurora_speaker_upgrade.asahi_firmware import audio_tuning as at

        class I:
            unit = at.unit_id(b"S\0")
        with tempfile.TemporaryDirectory() as t:
            chosen = os.path.join(t, "spid")
            with open(chosen, "wb") as f:
                f.write(struct.pack(">I", 0xFFFF))
            b1, b2 = os.path.join(t, "b1"), os.path.join(t, "b2")
            for d, spid in ((b1, 0xFFFF), (b2, 3)):
                os.makedirs(d)
                with open(os.path.join(d, "manifest.json"), "w") as f:
                    json.dump({"unit_id": I.unit, "speaker_id": spid}, f)
            # chosen 65535 -> this unit's bundle (a bundle's 65535 is skipped too)
            self.assertEqual(upgrade.speaker_id_source(I(), chosen, [b1, b2])[:2], (3, True))
            # nothing valid anywhere -> unknown: the AID that selects by spid refuses
            self.assertEqual(upgrade.speaker_id_source(I(), chosen, [b1])[:2], (None, False))
        per_vendor = plistlib.dumps({"AID9": {"Built-in Speaker": [{"Selector": "spid", "Value": 3}]}})
        with tempfile.TemporaryDirectory() as t:
            tun = os.path.join(t, collect.TUNINGS)
            os.makedirs(tun)
            with open(os.path.join(tun, "DeviceDSPDatabase.plist"), "wb") as f:
                f.write(per_vendor)

            class J:
                acoustic = 9
            with self.assertRaises(collect.SpeakerIdUnknown):
                collect.collect(t, J(), None, False)

    def test_fake_ioreg(self):
        class I:
            acoustic_raw, spts, target_type, serial = (9).to_bytes(4, "little"), b"x", b"J316sAP\0", b"S\0"
        from aurora_speaker_upgrade.asahi_firmware import audio_tuning as at
        run = collect.FakeRun(I(), "25C56", 0)
        self.assertEqual(at.probe(run), (I.acoustic_raw, b"x"))
        self.assertEqual(at.probe_speaker_id(run), 0)
        self.assertEqual(at.probe_identity(run), ("j316s", at.unit_id(b"S\0")))
        self.assertEqual(at.os_build(run), "25C56")
        self.assertIsNone(at.probe_speaker_id(collect.FakeRun(I(), "25C56", None)))


class RecordsThisReaderDoesNotRead(unittest.TestCase):
    """A record a newer installer writes before this speakerguardd reads it
    (UNREAD_RECORDS) is dropped with its file; `buzzkill_quadrature`, which
    speakerguardd v2 reads since #244, is kept."""

    BIN = "buzzkill-quadrature.bin"
    FUTURE = {"future_record": "future-record.bin"}

    def manifest(self, buzzkill, future=False):
        from aurora_speaker_upgrade.asahi_firmware import audio_tuning as at
        doc = {"schema": 2, "kind": "aurora-audio-tuning", "aid": "AID36", "acoustic_id": 36,
               "unit_id": "u" * 64, "board": "j999", "macos_build": "00A000", "complete": True,
               "source_file_count": 1, "speaker_id": None,
               "files": [{"path": "AID36/a.plist", "bytes": 3,
                          "sha256": hashlib.sha256(b"abc").hexdigest()}]}
        if buzzkill:
            doc["buzzkill_quadrature"] = {"path": self.BIN, "bytes": 80, "sha256": "0" * 64,
                                          "version": 1, "format": "f32le-sos4-output-major",
                                          "sections": 4}
        if future:
            doc["future_record"] = {"path": "future-record.bin", "bytes": 4, "sha256": "0" * 64}
        return at.MANIFEST, json.dumps(doc, indent=2, sort_keys=True).encode("utf-8")

    def bundle(self, buzzkill, future=False, with_file=True):
        name, data = self.manifest(buzzkill, future)
        b = {name: data, "AID36/a.plist": b"abc", "lsm2-mask-lattice.bin": b"L" * 800}
        if buzzkill:
            b[self.BIN] = b"\x01" * 80
        if future and with_file:
            b["future-record.bin"] = b"FFFF"
        return b

    def test_the_buzzkill_matrix_is_kept(self):
        self.assertNotIn("buzzkill_quadrature", collect.UNREAD_RECORDS)
        plain = self.bundle(True)
        b, dropped = collect.for_this_reader(plain)
        self.assertIs(b, plain)
        self.assertEqual(dropped, [])

    def test_an_unread_record_and_its_file_are_dropped(self):
        from unittest import mock
        with mock.patch.dict(collect.UNREAD_RECORDS, self.FUTURE):
            b, dropped = collect.for_this_reader(self.bundle(True, future=True))
            self.assertEqual(dropped, ["future_record"])
            self.assertEqual(b, self.bundle(True))
            b, dropped = collect.for_this_reader(self.bundle(True, future=True, with_file=False))
            self.assertEqual(dropped, ["future_record"])
            self.assertEqual(b, self.bundle(True))

    def test_a_malformed_unread_record_refuses(self):
        from unittest import mock
        from aurora_speaker_upgrade.asahi_firmware import audio_tuning as at
        b = self.bundle(False, future=True)
        m = json.loads(b[at.MANIFEST])
        m["future_record"]["path"] = "AID36/a.plist"
        b[at.MANIFEST] = json.dumps(m).encode()
        with mock.patch.dict(collect.UNREAD_RECORDS, self.FUTURE), self.assertRaises(collect.CollectError):
            collect.for_this_reader(b)


class DualKernelRun(unittest.TestCase):
    """cmd_run on a dual kernel (linux 98cb6a86+): any older daemon stops, the tuning
    compiles, the interface goes to the lease right before the self-check
    (which makes this kernel's hardware record with --switch-interface, then
    verifies), and only then the setting is written and v2 restarted."""

    def test_order_and_setting(self):
        calls, rc, iface = self.dual_run()
        self.assertEqual(rc, "ok")
        self.assertEqual(iface, "v2\n")
        names = self.names(calls)
        i = names.index
        # the session stops before the lease and starts on the new graph before verify
        self.assertLess(i("speakerguardd-provision run"), i("session_stop"))
        self.assertLess(i("session_stop"), i("iface"))
        self.assertLess(i("speakerguardd-provision activate"), i("session_start"))
        self.assertLess(i("session_start"), i("speakerguardd-selfcheck verify"))
        self.assertEqual(names.count("session_stop"), 1)
        self.assertEqual(names.count("session_start"), 1)

    def test_refusal_leaves_the_speakers_at_the_floor(self):
        """A refusal before supervisor startup does not touch a supervisor
        it did not start. The verified rollback restores only the session."""
        calls, rc, iface = self.dual_run(verify_rc=1)
        self.assertEqual(rc, "refused")
        self.assertIsNone(iface)
        names = self.names(calls)
        i = names.index
        last = len(names) - 1 - names[::-1].index("session_start")
        self.assertLess(i("session_stop"), i("iface"))
        self.assertNotIn(("systemctl", "stop", "speakerguardd-v2.service"), calls)
        self.assertLess(names.index("speakerguardd-provision deactivate"), last)
        self.assertNotIn(("iface", "Speaker Volume Unlock"), calls)
        self.assertNotIn(("systemctl", "restart", "speakerguardd-v2.service"), calls)
        self.assert_no_older_start(calls)

    def assert_no_older_start(self, calls):
        for c in calls:
            if c[0] == "systemctl" and c[1] in ("start", "restart", "enable", "unmask", "reset-failed"):
                self.assertNotIn("speakersafetyd", " ".join(c), c)
                self.assertNotEqual(c[-1], "speakerguardd.service", c)

    def test_session_that_will_not_stop_refuses_before_the_switch(self):
        calls, rc, iface = self.dual_run(session_stop_ok=False)
        self.assertEqual(rc, "refused")
        names = self.names(calls)
        self.assertNotIn(("iface", "Speaker Protection"), calls)
        self.assertNotIn("speakerguardd-selfcheck run", names)
        self.assertNotIn("session_start", names)
        self.assertNotIn("speakerguardd-provision deactivate", names)
        self.assertEqual(names.count("session_stop"), 1)
        self.assert_no_older_start(calls)

    def test_session_stop_timeout_is_a_refusal(self):
        import subprocess
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up

        def run(argv, **kw):
            if argv[-1] == "--help":
                import types
                return types.SimpleNamespace(returncode=0, stdout="session-stop session-start", stderr="")
            raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
        with mock.patch.object(up, "tool", lambda n: "/x/" + n), mock.patch.object(up, "run", run), \
                mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"), \
                mock.patch.object(up, "say", lambda m: None):
            with self.assertRaises(up.Refused):
                up.session_stop()
            up.session_start()  # never raises
        self.assertGreater(up.SESSION_STOP_LIMIT_S, 15 + 10 + 15)

    def names(self, calls):
        return [c[0] if c[0] != "run" else os.path.basename(c[1][0]) + " " + c[1][1] for c in calls]

    def dual_run(self, verify_rc=0, session_stop_ok=True, *, owner="inactive", card_change=None,
                 bad_read=None, help_text="run verify --switch-interface --json deactivate", report="live-pilot",
                 session_started=True):
        import tempfile, types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        calls = []
        rc = iface = None
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "store")
            conf = os.path.join(d, "speakerguardd.conf")
            params = os.path.join(d, "params.bin")
            with open(params, "wb") as f:
                f.write(b"synthetic")
            with open(conf, "w") as f:
                f.write("SGV2_TUNING=--bundle /b\n")

            class Ident:
                unit, board, acoustic = "u" * 64, "j316s", 9

                def __init__(self, adt):
                    pass

                def matches_dt(self):
                    return True

            def run(argv, **kw):
                if argv[-1] == "--help":
                    return types.SimpleNamespace(returncode=0, stdout=help_text, stderr="")
                calls.append(("run", tuple(argv)))
                code = verify_rc if argv[1:2] == ["verify"] else 0
                if argv[1:2] == ["verify"] and not code:
                    path = argv[argv.index("--json") + 1]
                    data = dict(result="pass", board="j316s", kernel=os.uname().release,
                                params_sha256=hashlib.sha256(b"synthetic").hexdigest(),
                                graph_scope="live-pilot",
                                steps=[dict(name=k, result="pass") for k in ("kernel", "hardware", "voicing", "graph")])
                    if report == "missing":
                        # A pass left behind in the shared scratch directory must not count.
                        path = os.path.join(d, "s", "selfcheck.json")
                    elif report == "changed":
                        with open(params, "wb") as f:
                            f.write(b"changed")
                    elif report == "wrong-board":
                        data["board"] = "j413"
                    else:
                        data["graph_scope"] = report
                    with open(path, "w") as f:
                        f.write("{" if report == "invalid" else json.dumps(data))
                return types.SimpleNamespace(returncode=code, stdout="", stderr="")

            def stop():
                calls.append(("session_stop",))
                if not session_stop_ok:
                    raise up.Refused("the seat user's audio session did not stop")
            def read_card(number):
                calls.append(("read_card", number))
                return "changed" if self.names(calls).count("read_card") == card_change else "AppleJ316"

            def read_iface(number):
                calls.append(("read_iface", number))
                if self.names(calls).count("read_iface") == bad_read:
                    return None
                return up.IF_V2 if "iface" in self.names(calls) else up.IF_UNLOCK
            a = types.SimpleNamespace(store=store, adt=None, no_switch=False, force=False, scratch=os.path.join(d, "s"))
            with contextlib.ExitStack() as es:
                es.enter_context(mock.patch.object(up.collect, "Identity", Ident))
                es.enter_context(mock.patch.object(up, "interface_mode", return_value=("dual", "1")))
                es.enter_context(mock.patch.object(up, "card_identity", read_card))
                es.enter_context(mock.patch.object(up, "dedicated_speaker_card", return_value=False))
                es.enter_context(mock.patch.object(up, "acquire", return_value=({}, {"source": "ipsw", "aid": "AID9"})))
                es.enter_context(mock.patch.object(up, "digest", return_value="dg"))
                es.enter_context(mock.patch.object(up.Store, "put_bundle", lambda self, b: None))
                es.enter_context(mock.patch.object(up.Store, "read_bundle", lambda self: None))
                es.enter_context(mock.patch.object(up, "PROVISION_CONF", os.path.join(d, "provision.conf")))
                es.enter_context(mock.patch.object(up, "V2_CONF", conf))
                es.enter_context(mock.patch.object(up, "PARAMS", params))
                es.enter_context(mock.patch.object(up, "tool", lambda name: "/x/" + name))
                es.enter_context(mock.patch.object(up, "run", run))
                es.enter_context(mock.patch.object(up, "older_stop", lambda: calls.append(("older_stop",))))
                es.enter_context(mock.patch.object(up, "session_stop", stop))
                es.enter_context(mock.patch.object(up, "session_start",
                                                   lambda: calls.append(("session_start",)) or session_started))
                es.enter_context(mock.patch.object(up, "interface_set", lambda card, v: calls.append(("iface", v))))
                es.enter_context(mock.patch.object(up, "interface_get", read_iface))
                es.enter_context(mock.patch.object(up, "systemctl", lambda *x: calls.append(("systemctl",) + x) or types.SimpleNamespace(returncode=0, stdout=owner, stderr="")))
                es.enter_context(mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"))
                es.enter_context(mock.patch.object(up, "say", lambda m: None))
                es.enter_context(mock.patch.object(up, "wait_v2_granted", return_value=True))
                try:
                    rc = "ok" if up.cmd_run(a) == up.EXIT_OK else "other"
                except up.Refused:
                    rc = "refused"
                except up.Retry:
                    rc = "retry"
                iface = up.read_text(os.path.join(store, "interface"))
        return calls, rc, iface

    def test_switch_never_pilots_after_unconfirmed_session_restart(self):
        for status in (False, None):
            calls, rc, iface = self.dual_run(session_started=status)
            self.assertEqual((rc, iface), ("refused", None))
            self.assertNotIn("speakerguardd-selfcheck verify", self.names(calls))
            self.assertIn("speakerguardd-provision deactivate", self.names(calls))
            self.assert_no_older_start(calls)

    def test_switch_needs_fresh_bound_pilot_even_on_exit_zero(self):
        for report in ("configuration-only", "missing", "wrong-board", "invalid", "changed"):
            with self.subTest(report=report):
                calls, rc, iface = self.dual_run(report=report)
                self.assertEqual((rc, iface), ("refused", None))
                self.assertIn("speakerguardd-provision deactivate", self.names(calls))
                self.assertNotIn(("systemctl", "restart", "speakerguardd-v2.service"), calls)
                self.assert_no_older_start(calls)

    def test_dual_switch_does_not_disturb_a_running_supervisor(self):
        for owner in ("active", "activating", ""):
            calls, rc, iface = self.dual_run(owner=owner)
            self.assertEqual((rc, iface), ("retry", None))
            self.assertNotIn("older_stop", self.names(calls))
            self.assertNotIn("session_stop", self.names(calls))
            self.assertFalse(any(c[:2] == ("systemctl", "stop") for c in calls))

    def test_recheck_before_write_graph_and_success(self):
        # Initial discovery, post-acquisition, before write, before test,
        # before activation, after verification, after supervisor readiness.
        for changed in range(3, 8):
            with self.subTest(changed=changed):
                calls, rc, iface = self.dual_run(card_change=changed)
                self.assertEqual((rc, iface), ("retry", None))
                self.assertEqual("iface" in self.names(calls), changed > 3)
                self.assertEqual("speakerguardd-selfcheck run" in self.names(calls), changed > 4)
                self.assertEqual("speakerguardd-provision activate" in self.names(calls), changed > 5)
                self.assert_no_older_start(calls)
        for read in range(1, 6):
            with self.subTest(read=read):
                calls, rc, iface = self.dual_run(bad_read=read)
                self.assertEqual((rc, iface), ("retry", None))
                self.assertEqual("iface" in self.names(calls), read > 1)
                self.assertEqual("speakerguardd-selfcheck run" in self.names(calls), read > 2)
                self.assertEqual("speakerguardd-provision activate" in self.names(calls), read > 3)
                self.assert_no_older_start(calls)

    def test_dual_switch_refuses_incompatible_selfcheck(self):
        for text in ("run check", "run verify", "run --switch-interface", "run verify --switch-interface"):
            calls, rc, iface = self.dual_run(help_text=text)
            self.assertEqual((rc, iface), ("refused", None))
            self.assertNotIn("speakerguardd-selfcheck run", self.names(calls))
            self.assertNotIn("speakerguardd-provision activate", self.names(calls))

    def test_unknown_session_stop_never_passes(self):
        import subprocess
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        for tool, rc, text in ((None, 0, ""), ("/fake", 1, "session-stop"), ("/fake", 0, "session-stop-other")):
            with mock.patch.object(up, "tool", return_value=tool), mock.patch.object(up, "run",
                    return_value=subprocess.CompletedProcess([], rc, text, "")), mock.patch.object(up, "run_v2") as invoke:
                with self.assertRaises(up.Refused):
                    up.session_stop()
                invoke.assert_not_called()

    def test_order_before_the_session_hooks(self):
        calls, rc, _ = self.dual_run()
        names = self.names(calls)
        i = names.index
        self.assertLess(i("older_stop"), i("speakerguardd-provision run"))
        self.assertLess(i("speakerguardd-provision run"), i("iface"))
        self.assertLess(i("iface"), i("speakerguardd-selfcheck run"))
        self.assertLess(i("speakerguardd-selfcheck run"), i("speakerguardd-selfcheck verify"))
        # the graph is generated from the new record before verify (whose graph step needs it)
        self.assertLess(i("speakerguardd-selfcheck run"), i("speakerguardd-provision activate"))
        self.assertLess(i("speakerguardd-provision activate"), i("speakerguardd-selfcheck verify"))
        sc = [c[1] for c in calls if c[0] == "run" and c[1][1:2] == ("run",) and "selfcheck" in c[1][0]][0]
        self.assertIn("--switch-interface", sc)
        self.assertEqual(sc[-2:], ("--bundle", "/b"))
        self.assertIn(("iface", "Speaker Protection"), calls)


class BootRefusalRecord(unittest.TestCase):
    """The boot unit does not redo a refusal at every boot: same unit, kernel
    and speakerguardd -> skipped (exit 0); a by-hand run, or any change of
    the key, tries again; a success clears the record."""

    def setUp(self):
        import tempfile, types
        from aurora_speaker_upgrade import upgrade as up
        self.up, self.dir = up, tempfile.mkdtemp()
        self.calls, self.result = 0, "refuse"
        self.saved = (up._cmd_run, collect.Identity, up.refusal_key, up.Store.ensure)
        test = self

        def fake_run(a):
            test.calls += 1
            if test.result == "refuse":
                raise up.Refused("the speaker self-check refused this Mac (exit 1)")
            return up.EXIT_OK
        up._cmd_run = fake_run
        collect.Identity = lambda adt=None: types.SimpleNamespace(unit="u1")
        self.key = "k1"
        up.refusal_key = lambda identity, *_: test.key
        up.Store.ensure = lambda self: os.makedirs(self.root, mode=0o700, exist_ok=True)
        self.a = lambda boot: types.SimpleNamespace(
            store=self.dir, adt=None, at_boot=boot, seat_pending=os.path.join(self.dir, "seat-pending"),
            notice=os.path.join(self.dir, "notice"))

    def tearDown(self):
        import shutil
        up = self.up
        up._cmd_run, collect.Identity, up.refusal_key, up.Store.ensure = self.saved
        shutil.rmtree(self.dir)

    def test_refusal_is_recorded_and_skipped_at_boot(self):
        up = self.up
        with self.assertRaises(up.Refused):
            up.cmd_run(self.a(True))
        rec = json.load(open(os.path.join(self.dir, "refused.json")))
        self.assertEqual(rec["key"], "k1")
        self.assertIn("self-check refused", rec["reason"])
        self.assertEqual(oct(os.stat(os.path.join(self.dir, "refused.json")).st_mode & 0o777), "0o600")
        self.assertEqual(up.cmd_run(self.a(True)), up.EXIT_OK)
        self.assertEqual(self.calls, 1)

    def test_by_hand_and_new_key_try_again(self):
        up = self.up
        with self.assertRaises(up.Refused):
            up.cmd_run(self.a(True))
        with self.assertRaises(up.Refused):
            up.cmd_run(self.a(False))
        self.assertEqual(self.calls, 2)
        self.key = "k2"
        self.result = "pass"
        self.assertEqual(up.cmd_run(self.a(True)), up.EXIT_OK)
        self.assertEqual(self.calls, 3)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "refused.json")))

    def test_key_covers_kernel_and_tools(self):
        import types
        up = self.up
        k = self.saved[2](types.SimpleNamespace(unit="u1"))
        self.assertRegex(k, r"^[0-9a-f]{64}$")
        self.assertNotEqual(k, self.saved[2](types.SimpleNamespace(unit="u2")))

    def test_stage2_repair_retries_a_refusal_without_a_kernel_update(self):
        from subprocess import CompletedProcess
        from unittest.mock import patch

        up = self.up
        up.refusal_key = self.saved[2]
        result = CompletedProcess([], 0, "1234567890abcdef\n")
        with patch.object(up, "tool", return_value="/fixture/selfcheck"), patch.object(up, "run", return_value=result):
            with self.assertRaises(up.Refused):
                up.cmd_run(self.a(True))
            self.assertEqual(up.cmd_run(self.a(True)), up.EXIT_OK)
            self.assertEqual(self.calls, 1)
            result.stdout = "fedcba0987654321\n"
            self.result = "pass"
            self.assertEqual(up.cmd_run(self.a(True)), up.EXIT_OK)
            self.assertEqual(self.calls, 2)
            self.assertFalse(os.path.exists(os.path.join(self.dir, "refused.json")))

    def test_tuning_arrival_retries_a_refusal_at_boot(self):
        import tempfile, types
        up = self.up
        real_key = self.saved[2]
        with tempfile.TemporaryDirectory() as vendor_dir, tempfile.TemporaryDirectory() as store_bundle:
            ident = types.SimpleNamespace(unit="u1")
            k_empty = real_key(ident, [vendor_dir], store_bundle)
            manifest = os.path.join(vendor_dir, up.audio_tuning.MANIFEST)
            with open(manifest, "wb") as f:
                f.write(b'{"aid":"AID20","macos_build":"26B123"}')
            k_vendor = real_key(ident, [vendor_dir], store_bundle)
            self.assertNotEqual(k_empty, k_vendor)
            with open(manifest, "wb") as f:
                f.write(b'{"aid":"AID20","macos_build":"26C1"}')
            k_updated = real_key(ident, [vendor_dir], store_bundle)
            self.assertNotEqual(k_vendor, k_updated)
            with open(os.path.join(store_bundle, up.audio_tuning.MANIFEST), "wb") as f:
                f.write(b'{"aid":"AID20","macos_build":"26B123"}')
            self.assertNotEqual(k_updated, real_key(ident, [vendor_dir], store_bundle))

        up.refusal_key = real_key
        with tempfile.TemporaryDirectory() as vendor_dir:
            args = lambda boot: types.SimpleNamespace(
                store=self.dir, adt=None, at_boot=boot, installer_dirs=[vendor_dir]
            )
            with self.assertRaises(up.Refused):
                up.cmd_run(args(True))
            self.assertEqual(up.cmd_run(args(True)), up.EXIT_OK)
            self.assertEqual(self.calls, 1)
            with open(os.path.join(vendor_dir, up.audio_tuning.MANIFEST), "wb") as f:
                f.write(b'{"aid":"AID20","macos_build":"26B123"}')
            self.result = "pass"
            self.assertEqual(up.cmd_run(args(True)), up.EXIT_OK)
            self.assertEqual(self.calls, 2)
            self.assertFalse(os.path.exists(os.path.join(self.dir, "refused.json")))


class FirstBootNoSeatRetry(unittest.TestCase):
    """speakerguardd#274: first boot before a regular user exists (plasma-setup
    / gnome-initial-setup, or a multi-user Mac before first login) leaves the
    speakers at the floor, writes no refused.json, marks seat-pending for the
    seat follower, and retries on the first login; a later refusal clears the
    marker and keeps the floor."""

    def run_upgrade(self, at_boot, prov_rc, prov_stderr="", selfcheck_err=None, existing_marker=False,
                    prov_sequence=None, seat_after_mark=None, acquire_exc=None, rows=True, mode="dual",
                    existing_notice=False):
        import contextlib
        import stat
        import subprocess
        import tempfile
        import types
        from unittest import mock
        from aurora_speaker_upgrade import collect, upgrade as up

        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "store")
            pconf = os.path.join(d, "etc", "provision.conf")
            marker = os.path.join(d, "run", "seat-pending")
            notice = os.path.join(d, "run", "motd.d", "50-aurora-speakers.motd")
            if existing_marker:
                up.mark_seat_pending(marker)
            if existing_notice:
                up.write_notice("old", notice)
            bundle = {"manifest.json": json.dumps({"unit_id": "u1", "aid": "AID34", "macos_build": "27.2"}).encode()}
            ident = types.SimpleNamespace(unit="u1", board="j-test", acoustic=34, matches_dt=lambda: True)
            a = types.SimpleNamespace(
                store=store, adt=None, at_boot=at_boot, force=False, no_switch=False,
                seat_pending=marker, notice=notice, scratch=os.path.join(d, "scratch"),
                chosen=collect.CHOSEN_SPID, installer_dirs=[], ipsw=None,
            )

            events = []
            prov_calls = []
            seq = list(prov_sequence) if prov_sequence is not None else [(prov_rc, prov_stderr)]

            def fake_run_v2(argv, **kw):
                idx = len(prov_calls)
                prov_calls.append(argv)
                events.append(f"provision:{idx + 1}")
                rc_i, err_i = seq[min(idx, len(seq) - 1)]
                return subprocess.CompletedProcess(argv, rc_i, "", err_i)

            def fake_selfcheck(_a, _mode=None, **kwargs):
                events.append("selfcheck")
                if selfcheck_err is not None:
                    raise selfcheck_err

            back_calls = []
            real_back = up.back_to_floor
            real_mark = up.mark_seat_pending

            def spy_back(*args, **kw):
                back_calls.append(args)
                events.append("back_to_floor")
                return real_back(*args, **kw)

            def spy_mark(path=None):
                events.append("mark_seat_pending")
                return real_mark(path)

            acquire_waits = []

            def fake_acquire(i, a, w):
                acquire_waits.append(w)
                if acquire_exc is not None:
                    raise acquire_exc
                return bundle, {"aid": "AID34", "macos_build": "27.2", "source": "ipsw"}

            def fake_seat0_user():
                events.append(f"seat0_user:marker={os.path.exists(marker)}")
                return seat_after_mark

            patches = [
                (collect, "Identity", lambda adt=None: ident),
                (up, "refusal_key", lambda *_a, **_kw: "k1"),
                (up, "wait_interface_mode", lambda wait: (mode, "0")),
                (up, "interface_mode", lambda: (mode, "0")),
                (up, "playback_proof", lambda aid: [{"evidence": "x", "covers": ["a"]}] if rows else []),
                (up, "card_identity", lambda c: "AppleJ614"),
                (up, "dedicated_speaker_card", lambda c, i: False),
                (up, "require_v2_only", lambda c: None),
                (up, "acquire_waiting", fake_acquire),
                (up, "same_speaker_card", lambda m, c, i, *when: None),
                (up, "PROVISION_CONF", pconf),
                (up, "tool", lambda name: "/usr/libexec/speakerguardd/" + name),
                (up, "older_stop", lambda: None),
                (up, "session_stop", lambda: None),
                (up, "session_start", lambda: True),
                (up, "graph_deactivate", lambda: None),
                (up, "interface_set", lambda c, v: None),
                (up, "interface_get", lambda c: up.IF_V2),
                (up, "run_v2", fake_run_v2),
                (up, "selfcheck", fake_selfcheck),
                (up, "systemctl", lambda *args: subprocess.CompletedProcess(args, 0, "inactive", "")),
                (up, "wait_v2_granted", lambda since: True),
                (up, "back_to_floor", spy_back),
                (up, "mark_seat_pending", spy_mark),
                (up, "seat0_user", fake_seat0_user),
            ]
            with contextlib.ExitStack() as stack:
                for target, attr, val in patches:
                    stack.enter_context(mock.patch.object(target, attr, val))
                exc = None
                rc = None
                try:
                    rc = up.cmd_run(a)
                except Exception as e:
                    exc = e
                return {
                    "rc": rc,
                    "exc": exc,
                    "back_calls": len(back_calls),
                    "prov_calls": len(prov_calls),
                    "events": events,
                    "refused_exists": os.path.exists(os.path.join(store, "refused.json")),
                    "interface_exists": os.path.exists(os.path.join(store, "interface")),
                    "marker_exists": os.path.exists(marker),
                    "marker_mode": stat.S_IMODE(os.stat(marker).st_mode) if os.path.exists(marker) else None,
                    "marker_dir_mode": stat.S_IMODE(os.stat(os.path.dirname(marker)).st_mode) if os.path.exists(marker) else None,
                    "switched": up.Store(store).state().get("switched"),
                    "notice": open(notice).read() if os.path.exists(notice) else None,
                    "acquire_waits": acquire_waits,
                    "notice_dir_mode": stat.S_IMODE(os.stat(os.path.dirname(notice)).st_mode)
                    if os.path.exists(notice) else None,
                    "notice_mode": stat.S_IMODE(os.stat(notice).st_mode) if os.path.exists(notice) else None,
                }

    def test_no_seat_user_at_boot_leaves_floor_skips_refusal_and_marks_pending(self):
        from aurora_speaker_upgrade import upgrade as up
        for rc, err in ((up.EXIT_NO_SEAT, "no seat user: 0 regular users (none)"),
                        (1, "speakerguardd-provision:   - no seat user: 0 regular users (none)")):
            res = self.run_upgrade(at_boot=True, prov_rc=rc, prov_stderr=err)
            self.assertIsInstance(res["exc"], up.NoSeatUser)
            self.assertIsInstance(res["exc"], up.Retry)
            self.assertEqual(res["back_calls"], 1)
            self.assertEqual(res["prov_calls"], 1)
            self.assertFalse(res["refused_exists"])
            self.assertFalse(res["interface_exists"])
            self.assertFalse(res["switched"])
            self.assertTrue(res["marker_exists"])
            self.assertEqual(res["marker_mode"], 0o600)
            self.assertEqual(res["marker_dir_mode"], 0o700)

    def test_no_network_at_boot_marks_pending_and_says_why(self):
        """A fresh install's first boot without network (Wi-Fi is joined in
        the first-run wizard): the first seat0 login retries, nothing is
        recorded as refused, and a terminal login says why."""
        from aurora_speaker_upgrade import upgrade as up
        old_umask = os.umask(0o077)  # main()'s
        try:
            res = self.run_upgrade(at_boot=True, prov_rc=0, acquire_exc=up.Unreachable("no route to host"))
        finally:
            os.umask(old_umask)
        self.assertIsInstance(res["exc"], up.Unreachable)
        self.assertIsInstance(res["exc"], up.Retry)
        self.assertEqual(res["prov_calls"], 0)
        self.assertEqual(res["acquire_waits"], [up.NET_WAIT_S])
        self.assertTrue(res["marker_exists"])
        self.assertEqual(res["marker_mode"], 0o600)
        self.assertFalse(res["refused_exists"])
        self.assertFalse(res["interface_exists"])
        self.assertIn("muted", res["notice"])
        self.assertIn("network", res["notice"])
        self.assertIn("sudo aurora-speaker-upgrade", res["notice"])
        self.assertEqual(res["notice_mode"], 0o644)
        self.assertEqual(res["notice_dir_mode"], 0o755)

    def test_no_network_by_hand_marks_nothing(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=False, prov_rc=0, acquire_exc=up.Unreachable("no route to host"))
        self.assertIsInstance(res["exc"], up.Unreachable)
        self.assertEqual(res["acquire_waits"], [0])
        self.assertFalse(res["marker_exists"])
        self.assertIsNone(res["notice"])

    def test_no_network_on_v2_only_kernel_marks_pending_without_notice(self):
        """On a v2-only kernel v2's own gate may run the speakers from the
        installer's bundle: no notice that could be wrong."""
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, acquire_exc=up.Unreachable("dns"), mode="v2-only")
        self.assertTrue(res["marker_exists"])
        self.assertIsNone(res["notice"])

    def test_no_playback_rows_at_boot_says_how_to_switch(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, rows=False)
        self.assertEqual(res["rc"], up.EXIT_OK)
        self.assertEqual(res["prov_calls"], 0)
        self.assertFalse(res["marker_exists"])
        self.assertIn("AID34", res["notice"])
        self.assertIn("sudo aurora-speaker-upgrade --check", res["notice"])
        res = self.run_upgrade(at_boot=True, prov_rc=0, rows=False, mode="v2-only")
        self.assertIsNone(res["notice"])
        res = self.run_upgrade(at_boot=False, prov_rc=0, rows=False, existing_notice=True)
        self.assertEqual(res["rc"], up.EXIT_OK)
        self.assertTrue(res["switched"])
        self.assertIsNone(res["notice"])

    def test_switch_clears_notice(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, existing_marker=True, existing_notice=True)
        self.assertEqual(res["rc"], up.EXIT_OK)
        self.assertTrue(res["switched"])
        self.assertFalse(res["marker_exists"])
        self.assertIsNone(res["notice"])

    def test_boot_refusal_says_why(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=1, prov_stderr="the tuning does not compile")
        self.assertIsInstance(res["exc"], up.Refused)
        self.assertTrue(res["refused_exists"])
        self.assertIn("refused", res["notice"])

    def test_by_hand_no_seat_user_retries_without_marking_pending(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=False, prov_rc=up.EXIT_NO_SEAT, prov_stderr="no seat user: 0 regular users")
        self.assertIsInstance(res["exc"], up.NoSeatUser)
        self.assertFalse(res["refused_exists"])
        self.assertFalse(res["marker_exists"])

    def test_retry_after_login_switches_and_clears_marker(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(at_boot=True, prov_rc=0, existing_marker=True)
        self.assertIsNone(res["exc"])
        self.assertEqual(res["rc"], up.EXIT_OK)
        self.assertTrue(res["interface_exists"])
        self.assertTrue(res["switched"])
        self.assertFalse(res["marker_exists"])
        self.assertFalse(res["refused_exists"])

    def test_retry_refusal_keeps_floor_records_refused_and_clears_marker(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(
            at_boot=True, prov_rc=0,
            selfcheck_err=up.Refused("self-check refused"),
            existing_marker=True,
        )
        self.assertIsInstance(res["exc"], up.Refused)
        self.assertEqual(res["back_calls"], 1)
        self.assertFalse(res["interface_exists"])
        self.assertFalse(res["switched"])
        self.assertTrue(res["refused_exists"])
        self.assertFalse(res["marker_exists"])

    def test_login_race_between_provision_and_marker_reconciles_and_switches(self):
        """A first login arriving after provision() returned EXIT_NO_SEAT and
        before mark_seat_pending() published the marker is observed by the
        post-marker seat0 reconciliation and completes the switch immediately."""
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(
            at_boot=True, prov_rc=up.EXIT_NO_SEAT,
            prov_sequence=[(up.EXIT_NO_SEAT, "no seat user: 0 regular users (none)"), (0, "")],
            seat_after_mark="alice",
        )
        self.assertIsNone(res["exc"])
        self.assertEqual(res["rc"], up.EXIT_OK)
        self.assertEqual(res["prov_calls"], 2)
        self.assertEqual(res["back_calls"], 1)
        self.assertEqual(
            res["events"],
            ["provision:1", "back_to_floor", "mark_seat_pending", "seat0_user:marker=True", "provision:2", "selfcheck"],
        )
        self.assertTrue(res["interface_exists"])
        self.assertTrue(res["switched"])
        self.assertFalse(res["marker_exists"])
        self.assertFalse(res["refused_exists"])

    def test_login_race_reconcile_refusal_clears_marker_and_records_refused(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(
            at_boot=True, prov_rc=up.EXIT_NO_SEAT,
            prov_sequence=[(up.EXIT_NO_SEAT, "no seat user: 0 regular users (none)"), (0, "")],
            selfcheck_err=up.Refused("self-check refused"),
            seat_after_mark="alice",
        )
        self.assertIsInstance(res["exc"], up.Refused)
        self.assertEqual(res["prov_calls"], 2)
        self.assertEqual(res["back_calls"], 2)
        self.assertFalse(res["interface_exists"])
        self.assertFalse(res["switched"])
        self.assertTrue(res["refused_exists"])
        self.assertFalse(res["marker_exists"])

    def test_login_race_reconcile_still_no_seat_is_bounded_and_keeps_marker(self):
        from aurora_speaker_upgrade import upgrade as up
        res = self.run_upgrade(
            at_boot=True, prov_rc=up.EXIT_NO_SEAT,
            prov_sequence=[(up.EXIT_NO_SEAT, "no seat user: 0 regular users (none)")] * 2,
            seat_after_mark="alice",
        )
        self.assertIsInstance(res["exc"], up.NoSeatUser)
        self.assertEqual(res["prov_calls"], 2)
        self.assertEqual(res["back_calls"], 2)
        self.assertFalse(res["refused_exists"])
        self.assertFalse(res["interface_exists"])
        self.assertFalse(res["switched"])
        self.assertTrue(res["marker_exists"])


class V2Umask(unittest.TestCase):
    def test_v2_programs_run_with_the_units_umask(self):
        """B4: v2's provisioning and self-check run as their units would
        (umask 022), not with this tool's 077."""
        import subprocess, tempfile
        from aurora_speaker_upgrade import upgrade as up
        old = os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory() as d:
                r = up.run_v2(["sh", "-c", "umask"])
                self.assertEqual(r.stdout.strip(), "0022")
                self.assertEqual(up.run(["sh", "-c", "umask"]).stdout.strip(), "0077")
        finally:
            os.umask(old)


class StorePermissions(unittest.TestCase):
    """The store holds this Mac's extracted Apple tuning: root only (0700
    directories, 0600 files) after a run, whatever umask v2's own programs
    get (B4 gave them 022)."""

    def test_store_is_root_only_after_a_run(self):
        import stat, tempfile
        from aurora_speaker_upgrade import upgrade as up
        old = os.umask(0o077)  # what main() sets
        try:
            with tempfile.TemporaryDirectory() as d:
                st = up.Store(os.path.join(d, "store"))
                st.ensure()
                st.put_bundle({"manifest.json": b"{}", "tuning/AID13/a.aupreset": b"x" * 16})
                up.write_file(st.interface, "v2\n", 0o600)
                st.save({"switched": True})
                up.run_v2(["true"])  # v2 subprocesses get 022, the store does not change
                for root, dirs, files in os.walk(st.root):
                    self.assertEqual(stat.S_IMODE(os.stat(root).st_mode), 0o700, root)
                    for f in files:
                        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(root, f)).st_mode), 0o600, f)
        finally:
            os.umask(old)


class ConfigDirPermissions(unittest.TestCase):
    def test_a_config_dir_made_by_the_switch_is_world_readable(self):
        """J815: the switch wrote /etc/speakerguardd/provision.conf before v2
        had made /etc/speakerguardd; under this tool's umask 077 the directory
        came out 0700 and the seat user's session could not read v2's
        speakerguardd.conf (no speaker graph, no sound)."""
        import stat, tempfile
        from aurora_speaker_upgrade import upgrade as up
        old = os.umask(0o077)  # what main() sets
        try:
            with tempfile.TemporaryDirectory() as d:
                conf = os.path.join(d, "etc", "speakerguardd", "provision.conf")
                up.write_file(conf, "X=1\n")
                for sub in ("etc", os.path.join("etc", "speakerguardd")):
                    self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, sub)).st_mode), 0o755, sub)
                self.assertEqual(stat.S_IMODE(os.stat(conf).st_mode), 0o644)
                self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)  # an existing parent is left alone
        finally:
            os.umask(old)


class NoOlderDaemon(unittest.TestCase):
    """speakerguardd v2 is the only speaker protection: when a switch does
    not go through, nothing starts an older daemon (speakersafetyd,
    speakerguardd 0.1) and the volume lock is never written back."""

    def floor(self, mode, at_boot, *, fail=None, ident="AppleJ316", dedicated=False):
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        order = []
        store = types.SimpleNamespace(interface="/nonexistent/sgb6-interface", save=lambda st: None)
        def operation(name):
            order.append((name,))
            if name == fail:
                raise up.Refused(name)
            return True

        with mock.patch.object(up, "systemctl", lambda *a: order.append(("systemctl",) + a) or types.SimpleNamespace(returncode=int(fail == "stop"))), \
                mock.patch.object(up, "interface_set", lambda c, v: order.append(("interface", v))), \
                mock.patch.object(up, "interface_get", return_value=None if fail == "selector" else up.IF_UNLOCK), \
                mock.patch.object(up, "require_switch_idle", lambda *a, **kw: operation("idle")), \
                mock.patch.object(up, "graph_deactivate", lambda: operation("graph_deactivate")), \
                mock.patch.object(up, "session_stop", lambda: operation("session_stop")), \
                mock.patch.object(up, "session_start", lambda: operation("session_start")), \
                mock.patch.object(up, "starts_at_boot", lambda u: at_boot), \
                mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"), \
                mock.patch.object(up, "PROVISION_CONF", "/nonexistent/sgb6-provision.conf"):
            with (self.assertRaises((up.Refused, up.Retry)) if fail else contextlib.nullcontext()):
                up.back_to_floor(store, {}, mode, "1", ident, stopped=True, dedicated=dedicated, supervisor=up.v2_unit())
        return order

    def test_j715_failure_keeps_recovery_pending(self):
        order = self.floor("dual", False, ident="AppleJ715", dedicated=True)
        self.assertIn(("graph_deactivate",), order)
        self.assertNotIn(("session_start",), order)

    def test_dual_kernel(self):
        order = self.floor("dual", True)
        self.assertEqual(order, [("session_stop",), ("systemctl", "stop", "speakerguardd-v2.service"),
                                 ("idle",), ("graph_deactivate",), ("idle",), ("session_start",)])

    def test_ambiguous_rollback_keeps_session_down(self):
        for failure in ("session_stop", "stop", "idle", "graph_deactivate", "selector"):
            with self.subTest(failure=failure):
                self.assertNotIn(("session_start",), self.floor("dual", True, fail=failure))

    def test_missing_graph_helper_refuses_both_transitions(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        with mock.patch.object(up, "tool", return_value=None), mock.patch.object(up, "run_v2") as call:
            for operation in (up.graph_activate, up.graph_deactivate):
                with self.subTest(op=operation), self.assertRaises(up.Refused):
                    operation()
            call.assert_not_called()

    def test_v2_only_kernel(self):
        # v2 as it ran before (the installer's bundle), never anything else
        self.assertEqual(self.floor("v2-only", True), [("systemctl", "restart", "speakerguardd-v2.service")])
        self.assertEqual(self.floor("v2-only", False), [])

    def test_no_code_path_starts_an_older_daemon(self):
        from aurora_speaker_upgrade import upgrade as up
        for gone in ("legacy_start", "legacy_wanted", "back_to_legacy", "cmd_revert", "pcm_settle"):
            self.assertFalse(hasattr(up, gone), gone)
        with open(up.__file__) as f:
            src = f.read()
        self.assertNotIn("interface_set(card, IF_UNLOCK)", src)
        self.assertNotRegex(src, r'systemctl\("(start|enable|unmask)"[^)]*(speakersafetyd|older)')

    def test_older_stop_only_stops(self):
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        calls = []
        def control(*args):
            calls.append(args)
            return types.SimpleNamespace(returncode=0, stdout="" if "ExecCondition" in args else "inactive")
        with mock.patch.object(up, "systemctl", control), \
                mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"):
            up.older_stop()
        self.assertEqual(calls, [
            ("stop", "speakersafetyd.service"), ("show", "--property=ActiveState", "--value", "speakersafetyd.service"),
            ("show", "-p", "ExecCondition", "--value", "speakerguardd.service"),
            ("stop", "speakerguardd.service"), ("show", "--property=ActiveState", "--value", "speakerguardd.service")])

    def test_upstream_supervisor_is_never_stopped_as_legacy(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        import types
        gate = "{ path=/usr/libexec/speakerguardd/speakerguardd-gate ; argv[]=/usr/libexec/speakerguardd/speakerguardd-gate v2 ; }"
        def control(*args):
            if "ExecCondition" in args:
                return types.SimpleNamespace(returncode=0, stdout=gate if args[-1] == "speakerguardd.service" else "")
            return types.SimpleNamespace(returncode=0, stdout="active" if args[-1] == "speakerguardd.service" else "inactive")
        with mock.patch.object(up, "systemctl", side_effect=control) as ctl:
            self.assertEqual(up.v2_unit(), "speakerguardd.service")
            self.assertNotIn("speakerguardd.service", up.older_units())
            with mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"):
                with self.assertRaises(up.Retry):
                    up.older_stop()
            self.assertNotIn(mock.call("stop", "speakerguardd.service"), ctl.call_args_list)

    def test_legacy_state_must_be_known_and_stopped(self):
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        for rc, state in ((1, "inactive"), (0, ""), (0, "active"), (0, "activating"), (0, "deactivating")):
            with self.subTest(state=state), mock.patch.object(up, "older_units", return_value=["old.service"]), \
                    mock.patch.object(up, "systemctl", return_value=types.SimpleNamespace(returncode=rc, stdout=state)):
                with self.assertRaises(up.Retry):
                    up.older_stop()


class CheckKeepsTheInterface(unittest.TestCase):
    """--check can power the amps. On a Mac whose speakers v2 already owns it never
    lends them to the switch test (that left the kernel on the volume lock,
    lease 0 and the speakers at the floor until a reboot). Otherwise the
    switch test gives v2's lease back where it found it, and never writes
    the volume lock: from there the kernel returns by itself."""

    def setUp(self):
        from aurora_speaker_upgrade import upgrade as up
        from unittest import mock
        # Synthetic card 4 is dedicated, card 1 has the jack on it too.
        self.layout = self.enterContext(mock.patch.object(up, "dedicated_speaker_card",
                                                        side_effect=lambda card, ident: card == "4"))

    def test_graph_report_binds_the_scope_and_the_private_check(self):
        from aurora_speaker_upgrade import upgrade as up
        expected = dict(kernel="test-kernel", board="j715", params_sha256="1" * 64)
        steps = [dict(name=name, result="pass") for name in ("kernel", "hardware", "voicing", "graph")]
        report = dict(expected, result="pass", steps=steps, graph_scope="configuration-only")
        self.assertEqual(up.checked_graph_scope(report, expected), "configuration-only")
        self.assertEqual(up.checked_graph_scope(dict(report, graph_scope="live-pilot"), expected), "live-pilot")
        for malformed in (None, [], {}, dict(report, result="refused"), dict(report, graph_scope=None),
                          dict(report, board="other"), dict(report, kernel="previous"),
                          dict(report, params_sha256="0" * 64), dict(report, steps=steps[:-1]),
                          dict(report, steps=steps[:3] + steps[:1]),
                          dict(report, steps=steps[:3] + [dict(name="graph", result="cannot-run")])):
            self.assertIsNone(up.checked_graph_scope(malformed, expected))

    def test_private_check_rejects_a_live_pilot_even_with_matching_identity(self):
        from pathlib import Path
        from types import SimpleNamespace
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up

        def run(argv, **kw):
            reply = SimpleNamespace(returncode=0, stdout="", stderr="")
            if argv[1] == "--help":
                reply.stdout = ("run session-verify --private-speaker-card" if "provision" in argv[0] else
                                "run --switch-interface verify --conf --graph-dir --json --deferred")
            elif argv[1] == "run":
                if mode == "dual":
                    self.assertEqual(argv[-2:], ["--private-speaker-card", "4"])
                else:
                    self.assertNotIn("--private-speaker-card", argv)
                params = Path(argv[argv.index("--root") + 1]) / up.PARAMS.lstrip("/")
                params.parent.mkdir(parents=True)
                params.write_bytes(b"synthetic")
            elif argv[1] == "verify":
                report = Path(argv[argv.index("--json") + 1])
                self.assertEqual(Path(argv[argv.index("--graph-dir") + 1]), report.parent / "graph")
                report.write_text(json.dumps(dict(
                    result="pass", graph_scope=scope, board=identity.board, kernel=os.uname().release,
                    params_sha256=hashlib.sha256(b"synthetic").hexdigest(),
                    steps=[dict(name=n, result="pass") for n in ("kernel", "hardware", "voicing", "graph")],
                )))
            elif argv[1] != "generate":
                self.fail(f"unexpected command {argv}")
            return reply

        for mode, board in (("dual", "j715"), ("dual", "j616s"), ("v2-only", "j616s")):
            identity = SimpleNamespace(board=board, acoustic=38 if board == "j715" else 35, matches_dt=lambda: True)
            cases = [("configuration-only", None, up.EXIT_OK), ("live-pilot", None, up.EXIT_RETRY)]
            if mode == "dual":
                cases.extend(("configuration-only", fault, up.EXIT_RETRY) for fault in ("changed", "busy"))
            for scope, fault, expected in cases:
                with self.subTest(mode=mode, scope=scope, fault=fault), tempfile.TemporaryDirectory() as d, \
                        mock.patch.object(up.collect, "Identity", return_value=identity), \
                        mock.patch.object(up.collect, "write_bundle"), \
                        mock.patch.object(up, "interface_mode", return_value=(mode, "4")), \
                        mock.patch.object(up, "require_v2_only"), \
                        mock.patch.object(up, "card_identity", return_value="Apple" + board.upper()), \
                        mock.patch.object(up, "acquire", return_value=({}, {"source": "test"})), \
                        mock.patch.object(up, "digest", return_value="test"), \
                        mock.patch.object(up, "tool", side_effect=lambda name: "/mock/" + name), \
                        mock.patch.object(up, "systemctl", return_value=SimpleNamespace(returncode=0, stdout="inactive")), \
                        mock.patch.object(up, "check_hardware", return_value=("pass", "synthetic")) as switch, \
                        mock.patch.object(up, "require_check_window") as window, \
                        mock.patch.object(up, "interface_get", side_effect=[
                            up.IF_UNLOCK, up.IF_V2 if fault == "changed" else up.IF_UNLOCK]) as get, \
                        mock.patch.object(up, "require_switch_idle",
                                          side_effect=up.Retry("busy") if fault == "busy" else None) as idle, \
                        mock.patch.object(up, "session_start") as restart, \
                        mock.patch.object(up, "run", run), mock.patch.object(up, "say"):
                    output = Path(d) / "result.json"
                    args = SimpleNamespace(adt=None, json=output, scratch=d)
                    self.assertEqual(up.cmd_check(args), expected)
                    self.assertEqual(switch.call_count, int(mode == "dual"))
                    result = json.loads(output.read_text())
                    self.assertEqual(result["selfcheck"]["graph_scope"], scope)
                    restart.assert_not_called()
                    self.assertEqual(window.call_count, idle.call_count)
                    if mode == "dual":
                        self.assertEqual(switch.call_args.kwargs["before"], up.IF_UNLOCK)
                        self.assertEqual(result["session_recovery"], "manual-review")
                        self.assertEqual(idle.call_count, int(scope == "configuration-only"))
                        self.assertEqual(get.call_count, 1 + int(scope == "configuration-only" and fault != "busy"))
                        self.assertEqual([s["name"] for s in result["steps"]][-2:],
                                         ["hardware switch test", "selfcheck verify"])
                    else:
                        self.assertNotIn("session_recovery", result)
                        idle.assert_not_called()
                        get.assert_not_called()
                    if expected == up.EXIT_OK:
                        self.assertEqual(result["result"], "pass")
                        self.assertEqual(result["graph_scope"], "configuration-only")
                        self.assertIn("unverified", result["reason"])
                    else:
                        self.assertEqual(result["result"], "cannot-run")
                        self.assertEqual(result["steps"][-1]["result"], "cannot-run")
                        self.assertNotIn("graph_scope", result)

    def amixer(self, value):
        import types
        out = ("numid=9,iface=MIXER,name='Speaker Protection Interface'\n"
               "  ; type=ENUMERATED,access=rw------,values=1,items=2\n"
               "  ; Item #0 'Speaker Volume Unlock'\n  ; Item #1 'Speaker Protection'\n"
               f"  : values={value}\n")
        return types.SimpleNamespace(returncode=0, stdout=out, stderr="")

    def test_interface_get(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        for v, want in (("1", up.IF_V2), ("0", up.IF_UNLOCK), ("0,1", None), ("1\n : values=1", None)):
            with mock.patch.object(up, "run", lambda argv, **kw: self.amixer(v)):
                self.assertEqual(up.interface_get("AppleJ616"), want)

    def test_selector_timeout_is_an_unknown_interface(self):
        import subprocess
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        with mock.patch.object(up, "run", side_effect=subprocess.TimeoutExpired("read", 1)) as get:
            self.assertIsNone(up.interface_get("4", timeout=1))
            get.assert_called_once_with(["amixer", "-c", "4", "cget", "name=" + up.INTERFACE_CTL], timeout=1)

    def test_private_window_excludes_competing_checks_and_requires_stopped_login(self):
        from types import SimpleNamespace
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        for fault in ("active", "deferred", "denied", "running", "queued", "query", "login", "replaced", None):
            missing = FileNotFoundError()
            paths = {"active": [object()], "deferred": [missing, object()],
                     "denied": [PermissionError()]}.get(fault, [missing, missing])
            job = SimpleNamespace(returncode=int(fault == "query"), stderr="",
                                  stdout="1 speakersafetyd.service start waiting" if fault == "queued" else "")
            with self.subTest(fault=fault), mock.patch.object(up.os, "lstat", side_effect=paths), \
                    mock.patch.object(up, "recovery_identity", side_effect=[1, 2 if fault == "replaced" else 1]), \
                    mock.patch.object(up, "require_stopped", side_effect=up.Retry("running") if fault == "running" else None) as stop, \
                    mock.patch.object(up, "systemctl", return_value=job) as jobs, \
                    mock.patch.object(up, "_session", return_value=fault != "login") as seat:
                if fault is not None:
                    with self.assertRaises(up.Retry):
                        up.require_check_window(stopped=True)
                else:
                    up.require_check_window(stopped=True)
                    self.assertEqual(stop.call_count, 4)
                    self.assertEqual(jobs.call_args.args[0], "list-jobs")
                if fault in (None, "login", "replaced"):
                    seat.assert_called_once_with("session-verify", up.SESSION_STOP_LIMIT_S)
                else:
                    seat.assert_not_called()

    def test_private_window_rejects_replaced_or_unsafe_recovery(self):
        from pathlib import Path
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        with tempfile.TemporaryDirectory() as d, mock.patch.object(up, "SESSION_GRAPH", d):
            path = Path(d) / "session.stopped"
            with self.assertRaises(up.Retry):
                up.recovery_identity()
            path.write_text("synthetic")
            path.chmod(0o600)
            first = up.recovery_identity()
            new = Path(d) / "other"
            new.write_bytes(path.read_bytes())
            new.chmod(0o600)
            new.replace(path)
            second = up.recovery_identity()
            with mock.patch.object(up, "require_check_window", side_effect=[first, first, second]):
                recovery = up.CheckRecovery()
                recovery.verify()
                recovery.verify()
                with self.assertRaises(up.Retry):
                    recovery.verify()
            path.chmod(0o666)
            with self.assertRaises(up.Retry):
                up.recovery_identity()
            path.rename(new)
            path.symlink_to(new)
            with self.assertRaises(up.Retry):
                up.recovery_identity()

    def test_j715_rejects_redirected_recovery_before_stopping_anything(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        with mock.patch.dict(os.environ, {"SGV2_PROVISION_ROOT": "/fake"}), \
                mock.patch.object(up, "run") as run, mock.patch.object(up, "older_stop") as older, \
                mock.patch.object(up, "session_stop") as stop:
            with self.assertRaisesRegex(up.Retry, "cannot redirect"):
                up.check_hardware("/fake", "4", "/p", "/s", "/c", "AppleJ715")
            run.assert_not_called()
            older.assert_not_called()
            stop.assert_not_called()

    def test_existing_audio_recovery_blocks_another_upgrade(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d, mock.patch.object(up, "SESSION_GRAPH", d):
            up.require_no_recovery()
            record = Path(d) / "session.stopped"
            record.write_text("login=alice\n")
            with self.assertRaises(up.Retry):
                up.require_no_recovery()
            record.unlink()
            record.symlink_to("missing")
            with self.assertRaises(up.Retry):
                up.require_no_recovery()
            with mock.patch.object(up, "SESSION_GRAPH", record):
                with self.assertRaises(up.Retry):
                    up.require_no_recovery()

    def test_j715_requires_closed_named_pcms_and_zero_grants(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        from pathlib import Path
        import types
        with tempfile.TemporaryDirectory() as d, mock.patch.object(up, "run") as get:
            card = Path(d) / "card4"
            override = Path(d) / "override"
            override.write_text("0\n")
            for pcm, name in (("pcm9p", "Secondary (*)"), ("pcm7c", "Speaker Sense")):
                root = card / pcm
                (root / "sub0").mkdir(parents=True)
                (root / "info").write_text(f"id: {name}\n")
                (root / "sub0/status").write_text("closed\n")
            idle = types.SimpleNamespace(returncode=0, stdout="  : values=0\n")
            get.return_value = idle
            up.require_dedicated_idle("4", d, override)
            self.assertEqual(get.call_args_list, [
                mock.call(["amixer", "-c", "4", "cget", "name=" + n], timeout=4)
                for n in (up.IF_V2, up.IF_UNLOCK)])
            for path, bad in ((override, "1"), (card / "pcm9p/sub0/status", "RUNNING"),
                              (card / "pcm7c/sub0/status", ""), (card / "pcm7c/info", "id: Secondary")):
                original = path.read_text()
                path.write_text(bad)
                with self.subTest(file=path), self.assertRaises(up.Retry):
                    up.require_dedicated_idle("4", d, override)
                path.write_text(original)
            for index in range(2):
                for code, data in ((0, "1"), (0, "0\n: values=0"), (1, "0")):
                    reads = [idle, idle]
                    reads[index] = types.SimpleNamespace(returncode=code, stdout=": values=" + data)
                    get.side_effect = reads
                    with self.subTest(control=index, code=code, data=data), self.assertRaises(up.Retry):
                        up.require_dedicated_idle("4", d, override)
            (card / "pcm7c/sub0/status").unlink()
            with self.assertRaises(up.Retry):
                up.require_dedicated_idle("4", d, override)

    def test_failed_switch_never_restores_a_selector_or_starts_audio(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        import types
        for result, want in ((types.SimpleNamespace(returncode=2, stderr="pcm1p stayed in use for 15 s"), "cannot-run"),
                             (types.SimpleNamespace(returncode=1, stderr="switch refused"), "refused"),
                             (OSError("cannot start"), None)):
            with self.subTest(result=result), mock.patch.object(up, "older_stop"), \
                    mock.patch.object(up, "require_check_window"), \
                    mock.patch.object(up, "session_stop"), mock.patch.object(up, "session_start") as restart, \
                    mock.patch.object(up, "require_switch_idle"), mock.patch.object(up, "interface_set") as put, \
                    mock.patch.object(up, "interface_get", side_effect=[up.IF_V2, up.IF_V2]), \
                    mock.patch.object(up, "v2_tuning_args", return_value=[]), mock.patch.object(up, "run", side_effect=[result]) as run:
                args = ("/fake", "4", "/p", "/s", "/c", "AppleJ715")
                if want is None:
                    with self.assertRaisesRegex(up.Retry, "recovery pending"):
                        up.check_hardware(*args)
                else:
                    outcome, detail = up.check_hardware(*args)
                    self.assertEqual(outcome, want)
                    self.assertIn("recovery pending", detail)
                command = run.call_args.args[0]
                flag = command.index("--deferred")
                self.assertLess(flag, command.index("--"))
                self.assertEqual(command[flag + 1], "/s/selfcheck.deferred")
                put.assert_not_called()
                restart.assert_not_called()

    def test_restore_requires_idle_and_confirmed_selector_before_restart(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        import types
        for stage in ("write", "read", "busy", "idle"):
            with self.subTest(stage=stage), mock.patch.object(up, "older_stop"), \
                    mock.patch.object(up, "require_check_window"), \
                    mock.patch.object(up, "session_stop"), mock.patch.object(up, "session_start") as restart, \
                    mock.patch.object(up, "require_switch_idle", side_effect=[
                        None, up.Retry("competing owner") if stage == "busy" else None,
                        up.Retry("busy") if stage == "idle" else None]), \
                    mock.patch.object(up, "interface_set", side_effect=up.Refused("write") if stage == "write" else None), \
                    mock.patch.object(up, "interface_get", side_effect=[up.IF_V2, up.IF_V2, up.IF_UNLOCK, None]), \
                    mock.patch.object(up, "v2_tuning_args", return_value=[]), \
                    mock.patch.object(up, "run", return_value=types.SimpleNamespace(returncode=0)):
                with self.assertRaisesRegex((up.Retry, up.Refused), "recovery pending"):
                    up.check_hardware("/fake", "4", "/p", "/s", "/c", "AppleJ715")
                restart.assert_not_called()

    def test_j715_withholds_restart_even_when_the_selector_returns(self):
        from types import SimpleNamespace
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        lease, lock = up.IF_V2, up.IF_UNLOCK
        for before, after, waiting, restored in (
                (lock, lock, [], []), (lease, lease, [], []),
                (lease, lock, [], [lease]), (lock, lease, [lease, lock], [])):
            reads = [before, before, after, *waiting, *restored, before]
            with self.subTest(before=before, after=after), mock.patch.object(up, "older_stop"), \
                    mock.patch.object(up, "require_check_window") as window, \
                    mock.patch.object(up, "session_stop") as stop, mock.patch.object(up, "session_start") as start, \
                    mock.patch.object(up, "require_switch_idle") as idle, mock.patch.object(up, "interface_set") as put, \
                    mock.patch.object(up, "interface_get", side_effect=reads) as get, \
                    mock.patch.object(up.time, "sleep") as sleep, mock.patch.object(up, "v2_tuning_args", return_value=[]), \
                    mock.patch.object(up, "run", return_value=SimpleNamespace(returncode=0)) as run:
                result = up.check_hardware("/fake", "4", "/p", "/s", "/c", "AppleJ715")
                self.assertEqual(result, ("pass", "silent switch test passed on this kernel (private record)"))
                self.assertEqual(put.call_args_list, [mock.call("4", v) for v in restored])
                self.assertEqual(get.call_count, len(reads))
                self.assertEqual(sleep.call_count, len(waiting))
                self.assertEqual(idle.call_count, 3 + len(restored))
                run.assert_called_once()
                self.assertEqual(run.call_args.kwargs, {"umask": up.V2_UMASK})
                self.assertEqual(window.call_args_list, [mock.call(stopped=False)] + [mock.call(stopped=True)] * 3)
                stop.assert_called_once()
                start.assert_not_called()

    def test_j715_unknown_busy_changed_or_late_return_blocks_success(self):
        from types import SimpleNamespace
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        import subprocess
        lease, lock = up.IF_V2, up.IF_UNLOCK
        for fault in ("unknown", "changed", "busy", "timeout", "read timeout", "late"):
            poll = {"unknown": None, "timeout": lease,
                    "read timeout": subprocess.TimeoutExpired("read", 4)}.get(fault, lock)
            reads = [lock, lock, lease, *([poll] * 34 if fault == "timeout" else [poll]),
                     lease if fault == "changed" else lock]
            now = [0]
            def sleep(seconds):
                now[0] += seconds
            def read(card, **kw):
                if kw:
                    self.assertGreater(kw["timeout"], 0)
                    self.assertLessEqual(kw["timeout"], min(4, 35 - now[0]))
                    if fault == "late":
                        now[0] = 35
                value = reads.pop(0)
                if isinstance(value, Exception):
                    raise value
                return value

            with self.subTest(fault=fault), mock.patch.object(up, "older_stop"), \
                    mock.patch.object(up, "require_check_window"), \
                    mock.patch.object(up, "session_stop"), mock.patch.object(up, "session_start") as start, \
                    mock.patch.object(up, "require_switch_idle", side_effect=[
                        None, None, up.Retry("busy") if fault == "busy" else None]), \
                    mock.patch.object(up, "interface_set") as put, mock.patch.object(up, "interface_get", read), \
                    mock.patch.object(up.time, "monotonic", lambda: now[0]), mock.patch.object(up.time, "sleep", sleep), \
                    mock.patch.object(up, "v2_tuning_args", return_value=[]), \
                    mock.patch.object(up, "run", return_value=SimpleNamespace(returncode=0)):
                with self.assertRaisesRegex(up.Retry, "recovery pending"):
                    up.check_hardware("/fake", "4", "/p", "/s", "/c", "AppleJ715")
                self.assertEqual(now[0], 35 if fault in ("timeout", "late") else 1)
                put.assert_not_called()
                start.assert_not_called()

    def test_switch_test_hands_back_only_the_lease(self):
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        sets, ctl = [], []
        for found, after, want in ((up.IF_V2, up.IF_UNLOCK, [up.IF_V2]), (up.IF_V2, up.IF_V2, []),
                                   (up.IF_UNLOCK, up.IF_UNLOCK, []), (up.IF_UNLOCK, up.IF_V2, []), (None, None, [])):
            sets.clear()
            ctl.clear()
            reads = [found, found, after, found]
            with mock.patch.object(up, "interface_get", side_effect=reads), \
                    mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"), \
                    mock.patch.object(up, "same_speaker_card"), \
                    mock.patch.object(up, "interface_set", lambda c, v: sets.append(v)), \
                    mock.patch.object(up, "older_units", return_value=["speakersafetyd.service"]), \
                    mock.patch.object(up, "systemctl", lambda *a: ctl.append(a) or types.SimpleNamespace(returncode=0, stdout="inactive")), \
                    mock.patch.object(up, "session_stop", lambda: None), \
                    mock.patch.object(up, "session_start", return_value=True) as restart, \
                    mock.patch.object(up, "v2_tuning_args", return_value=[]), \
                    mock.patch.object(up, "run", return_value=types.SimpleNamespace(returncode=0)):
                res, detail = up.check_hardware("/x/selfcheck", "1", "/p", "/s", "/c", "AppleJ616")
            self.assertEqual(res, "cannot-run" if found is None else "pass")
            self.assertEqual(restart.call_count, int(found is not None))
            self.assertEqual("return pending" in detail, found == up.IF_UNLOCK and after == up.IF_V2)
            self.assertEqual(sets, want, found)
            # an older daemon that still ran is stopped, and stays stopped
            checks = [("show", "--property=ActiveState", "--value", name)
                      for name in ("speakersafetyd.service", *up.V2_UNITS)]
            self.assertEqual(ctl, [] if found is None else [
                ("stop", "speakersafetyd.service"), checks[0], *checks, *checks, *(checks if want else [])])

    def test_daemon_restart_vetoes_switch_and_restore(self):
        import types
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        for unit in ("speakersafetyd.service", *up.V2_UNITS):
            for after in (False, True):
                attempts = []
                def show(*args):
                    busy = args[-1] == unit and bool(attempts) == after
                    return types.SimpleNamespace(returncode=0, stdout="activating" if busy else "inactive")

                def switch(*args, **kwargs):
                    self.assertEqual(kwargs, {"umask": up.V2_UMASK})
                    attempts.append(args)
                    return types.SimpleNamespace(returncode=0)

                with self.subTest(unit=unit, after=after), mock.patch.object(up, "systemctl", show), \
                        mock.patch.object(up, "older_stop"), mock.patch.object(up, "same_speaker_card"), \
                        mock.patch.object(up, "session_stop"), mock.patch.object(up, "session_start") as restart, \
                        mock.patch.object(up, "v2_tuning_args", return_value=[]), mock.patch.object(up, "run", switch), \
                        mock.patch.object(up, "interface_set") as put, mock.patch.object(up, "interface_get",
                            side_effect=[up.IF_V2, up.IF_V2, up.IF_UNLOCK, up.IF_V2]):
                    with self.assertRaises(up.Retry):
                        up.check_hardware("/fake", "1", "/p", "/s", "/c", "AppleJ616")
                    self.assertEqual(len(attempts), int(after))
                    put.assert_not_called()
                    restart.assert_not_called()

    def test_unsupported_interface_after_switch_never_written(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        for value in (None, "unknown"):
            with self.subTest(value=value), mock.patch.object(up, "older_stop"), \
                    mock.patch.object(up, "require_stopped"), mock.patch.object(up, "v2_unit"), \
                    mock.patch.object(up, "same_speaker_card"), mock.patch.object(up, "session_stop"), \
                    mock.patch.object(up, "session_start") as restart, mock.patch.object(up, "run") as call, \
                    mock.patch.object(up, "v2_tuning_args", return_value=[]), mock.patch.object(up, "interface_set") as put, \
                    mock.patch.object(up, "interface_get", side_effect=[up.IF_V2, up.IF_V2, value, up.IF_V2]):
                call.return_value.returncode = 0
                with self.assertRaises(up.Retry):
                    up.check_hardware("/fake", "1", "/p", "/s", "/c", "AppleJ616")
                put.assert_not_called()
                restart.assert_not_called()

    def test_replaced_card_cannot_receive_test_or_restore(self):
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        for checks in ([up.Retry("gone")], [None, up.Retry("gone")]):
            with mock.patch.object(up, "same_speaker_card", side_effect=checks), \
                    mock.patch.object(up, "v2_unit"), mock.patch.object(up, "require_stopped"), \
                    mock.patch.object(up, "interface_get", return_value=up.IF_V2), \
                    mock.patch.object(up, "interface_set") as put, mock.patch.object(up, "older_stop"), \
                    mock.patch.object(up, "session_stop"), mock.patch.object(up, "session_start") as start, \
                    mock.patch.object(up, "v2_tuning_args", return_value=[]), mock.patch.object(up, "run") as run:
                run.return_value.returncode = 0
                with self.assertRaises(up.Retry):
                    up.check_hardware("/fake", "1", "/p", "/s", "/c", "AppleJ616")
                self.assertEqual(run.call_count, len(checks) - 1)
                put.assert_not_called()
                start.assert_not_called()

    def test_check_does_not_take_the_speakers_from_v2(self):
        import types, tempfile
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        ident = types.SimpleNamespace(board="j616s", acoustic=35, matches_dt=lambda: True)
        called = []
        with tempfile.TemporaryDirectory() as d:
            a = types.SimpleNamespace(adt=None, json=None, scratch=d)
            def run(argv, **kw):
                if argv[1:2] == ["--help"]:
                    return types.SimpleNamespace(returncode=0, stdout="run --switch-interface verify --conf", stderr="")
                if argv[1:2] == ["run"]:
                    os.makedirs(os.path.join(argv[-1], up.PARAMS.lstrip("/")).rsplit("/", 1)[0], exist_ok=True)
                    with open(os.path.join(argv[-1], up.PARAMS.lstrip("/")), "wb") as output:
                        output.write(b"blob")
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            with mock.patch.object(up.collect, "Identity", return_value=ident), \
                    mock.patch.object(up, "interface_mode", return_value=("dual", "AppleJ616")), \
                    mock.patch.object(up, "card_identity", return_value="AppleJ616"), \
                    mock.patch.object(up, "acquire", return_value=({}, {"route": 0, "source": "test"})), \
                    mock.patch.object(up, "digest", return_value="d"), \
                    mock.patch.object(up.collect, "write_bundle", lambda b, p: os.makedirs(p, exist_ok=True)), \
                    mock.patch.object(up, "tool", lambda n: "/x/" + n), \
                    mock.patch.object(up, "run", run), \
                    mock.patch.object(up, "interface_get", return_value=up.IF_V2), \
                    mock.patch.object(up, "systemctl", lambda *x: types.SimpleNamespace(returncode=0, stdout="active", stderr="")), \
                    mock.patch.object(up, "check_hardware", lambda *x: called.append(x) or ("pass", "")), \
                    mock.patch.object(up, "say", lambda m: None):
                rc = up.cmd_check(a)
        self.assertEqual(rc, up.EXIT_RETRY)
        self.assertEqual(called, [])


class CheckCompilesAgainstTheLiveCards(unittest.TestCase):
    """--check compiles in a private root, and speakerguardd-provision reads
    /proc/asound and /dev/snd under --root too. Without the live cards there
    it found no PCM info and no microphones, and every check was refused at
    compile."""

    def test_provision_root_sees_the_live_cards(self):
        import types, tempfile
        from unittest import mock
        from aurora_speaker_upgrade import upgrade as up
        ident = types.SimpleNamespace(board="j704", acoustic=39, matches_dt=lambda: True)
        seen = {}
        with tempfile.TemporaryDirectory() as d:
            a = types.SimpleNamespace(adt=None, json=None, scratch=d)
            def run(argv, **kw):
                if argv[1:2] == ["run"]:
                    root = argv[argv.index("--root") + 1]
                    for path in ("/proc/asound", "/dev/snd"):
                        link = os.path.join(root, path.lstrip("/"))
                        seen[path] = os.readlink(link) if os.path.islink(link) else None
                return types.SimpleNamespace(returncode=1, stdout="", stderr="stop after compile")
            with mock.patch.object(up.collect, "Identity", return_value=ident), \
                    mock.patch.object(up, "interface_mode", return_value=("dual", "AppleJ704")), \
                    mock.patch.object(up, "switch_layout", lambda *a, **kw: False), \
                    mock.patch.object(up, "same_speaker_card", lambda *a, **kw: None), \
                    mock.patch.object(up, "acquire", return_value=({}, {"route": 0, "source": "test"})), \
                    mock.patch.object(up, "digest", return_value="d"), \
                    mock.patch.object(up.collect, "write_bundle", lambda b, p: os.makedirs(p, exist_ok=True)), \
                    mock.patch.object(up, "tool", lambda n: "/x/" + n), \
                    mock.patch.object(up, "run", run), \
                    mock.patch.object(up, "say", lambda m: None):
                up.cmd_check(a)
        self.assertEqual(seen, {"/proc/asound": "/proc/asound", "/dev/snd": "/dev/snd"})


class RunRechecksTheLiveState(unittest.TestCase):
    """'run' on a Mac switched on record says "nothing to do" only while v2
    really holds the speakers in this boot (or at boot, where v2's own unit
    starts it); otherwise it switches again instead of leaving the speakers
    at the floor."""

    def setUp(self):
        import types
        from aurora_speaker_upgrade import upgrade as up
        self.up, self.types = up, types

    def test_active_but_unverified_is_never_a_reason_to_reswitch(self):
        from unittest import mock
        up = self.up
        with mock.patch.object(up, "v2_unit", return_value="speakerguardd-v2.service"), \
                mock.patch.object(up, "systemctl", return_value=self.types.SimpleNamespace(returncode=0)), \
                mock.patch.object(up, "interface_get", return_value=up.IF_V2) as interface, \
                mock.patch.object(up, "_supervisor_invocation", return_value={"_PID": "120"}) as ident, \
                mock.patch.object(up, "_supervisor_ready", return_value=True) as ready:
            self.assertTrue(up.v2_owns_speakers("dual", "1"))
            self.assertFalse(up.v2_owns_speakers("legacy-only", "1"))
            ready.return_value = False
            with self.assertRaises(up.Retry):
                up.v2_owns_speakers("dual", "1")
            ready.return_value = True
            ident.side_effect = [{"_PID": "120"}, {"_PID": "121"}]
            with self.assertRaises(up.Retry):
                up.v2_owns_speakers("dual", "1")
            interface.return_value = up.IF_UNLOCK
            with self.assertRaises(up.Retry):
                up.v2_owns_speakers("dual", "1")

    def run_with(self, at_boot, owns):
        import json, contextlib, io
        from unittest import mock
        up, types = self.up, self.types
        manifest = {"unit_id": "U1", "aid": "AID9", "macos_build": "25C56"}
        store = types.SimpleNamespace(state=lambda: {"switched": True, "route": 0}, interface="/x/interface",
                                      read_bundle=lambda: {up.audio_tuning.MANIFEST: json.dumps(manifest)})
        acquired = []
        with mock.patch.object(up, "Store", return_value=store), \
                mock.patch.object(up.collect, "Identity", return_value=types.SimpleNamespace(unit="U1", board="j316s", acoustic=9, matches_dt=lambda: True)), \
                mock.patch.object(up, "interface_mode", return_value=("dual", "AppleJ316")), \
                mock.patch.object(up, "dedicated_speaker_card", return_value=False), \
                mock.patch.object(up, "card_identity", return_value="AppleJ316"), \
                mock.patch.object(up, "read_text", return_value="v2\n"), \
                mock.patch.object(up, "v2_owns_speakers", return_value=owns), \
                mock.patch.object(up, "acquire", side_effect=lambda *x: acquired.append(1) or (_ for _ in ()).throw(up.Retry("stop here"))):
            a = types.SimpleNamespace(store="/x", adt=None, at_boot=at_boot)
            with contextlib.redirect_stderr(io.StringIO()):
                try:
                    rc = up._cmd_run(a)
                except up.Retry:
                    rc = "switching"
        return rc, acquired

    def test_nothing_to_do_while_v2_holds_them(self):
        self.assertEqual(self.run_with(False, True), (self.up.EXIT_OK, []))

    def test_switches_again_when_v2_does_not_hold_them(self):
        self.assertEqual(self.run_with(False, False), ("switching", [1]))

    def test_at_boot_trusts_the_record(self):
        self.assertEqual(self.run_with(True, False), (self.up.EXIT_OK, []))



class BootMigrationNeedsPlaybackRows(unittest.TestCase):
    """The boot unit moves a speaker to v2 only when protected playback rows
    (loud step and thermal ramp) are on record for its AID; a silent
    self-check pass alone does not move it. By hand, `run` still switches."""

    def setUp(self):
        import tempfile, types
        from aurora_speaker_upgrade import upgrade as up
        self.up, self.types = up, types
        self.dir = tempfile.mkdtemp(prefix="sgup-rows-")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir, ignore_errors=True)

    def gate_file(self, record, covers=("loud-step", "thermal-ramp")):
        p = os.path.join(self.dir, "gate.json")
        with open(p, "w") as f:
            f.write(record if isinstance(record, str) else
                    json.dumps({"playback_covers": list(covers), "playback_rows": record}))
        return p

    def row(self, covers, evidence="lab row"):
        return {"date": "2026-11-23", "board": "j000", "what": "w", "covers": covers, "evidence": evidence}

    def test_proof_needs_every_cover_and_evidence(self):
        up = self.up
        both = self.row(["loud-step", "thermal-ramp"])
        cases = [
            ({"AID7": [both]}, [both]),
            ({"AID7": [self.row(["loud-step"]), self.row(["thermal-ramp"])]}, 2),
            ({"AID7": [self.row(["loud-step"])]}, []),
            ({"AID7": [self.row(["loud-step", "thermal-ramp"], evidence="")]}, []),
            ({"AID8": [both]}, []),
            ({"AID7": [self.row(["loud-step", "thermal-ramp"], evidence=" ")]}, []),
            ({"AID7": [self.row(["loud-step", "thermal-ramp"], evidence={"x": 1})]}, []),
            ({"AID7": [self.row([{"a": 1}, "loud-step", "thermal-ramp"])]}, []),
            ({"AID7": "yes"}, []),
            (["AID7"], []),
            ("{not json", []),
        ]
        for record, want in cases:
            got = up.playback_proof(7, paths=(self.gate_file(record),))
            if isinstance(want, int):
                self.assertEqual(len(got), want, record)
            else:
                self.assertEqual(got, want, record)
        self.assertEqual(up.playback_proof(7, paths=(self.gate_file({"AID7": [both]}, covers=()),)), [])
        self.assertEqual(up.playback_proof(7, paths=(self.gate_file({"AID7": [both]}, covers=(["x"],)),)), [])
        self.assertEqual(up.playback_proof(7, paths=(os.path.join(self.dir, "missing.json"),)), [])

    def run_with(self, at_boot, proven, switched=False, bundle_unit=None):
        import contextlib, io
        from unittest import mock
        up, types = self.up, self.types
        bundle = {up.audio_tuning.MANIFEST: json.dumps({"unit_id": bundle_unit, "aid": "AID37"})} if bundle_unit else None
        store = types.SimpleNamespace(state=lambda: {"switched": switched}, interface="/x/interface",
                                      read_bundle=lambda: bundle)
        acquired = []
        ident = types.SimpleNamespace(unit="U1", board="j713", acoustic=37, matches_dt=lambda: True)
        with mock.patch.object(up, "Store", return_value=store), \
                mock.patch.object(up.collect, "Identity", return_value=ident), \
                mock.patch.object(up, "interface_mode", return_value=("v2-only", "AppleJ713")), \
                mock.patch.object(up, "dedicated_speaker_card", return_value=True), \
                mock.patch.object(up, "require_v2_only"), \
                mock.patch.object(up, "card_identity", return_value="AppleJ713"), \
                mock.patch.object(up, "playback_proof", return_value=[{"evidence": "x"}] if proven else []), \
                mock.patch.object(up, "acquire", side_effect=lambda *x: acquired.append(1) or (_ for _ in ()).throw(up.Retry("stop here"))):
            a = types.SimpleNamespace(store="/x", adt=None, at_boot=at_boot)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                try:
                    rc = up._cmd_run(a)
                except up.Retry:
                    rc = "switching"
        return rc, acquired, err.getvalue()

    def test_boot_leaves_an_unproven_speaker_alone(self):
        rc, acquired, err = self.run_with(True, False)
        self.assertEqual((rc, acquired), (self.up.EXIT_OK, []))
        self.assertIn("AID37: no protected playback row", err)

    def test_a_switched_record_of_another_unit_does_not_skip_the_rule(self):
        # A root file system moved from a switched Mac onto another one.
        rc, acquired, err = self.run_with(True, False, switched=True, bundle_unit="OTHER")
        self.assertEqual((rc, acquired), (self.up.EXIT_OK, []))
        self.assertIn("no protected playback row", err)

    def test_boot_moves_a_proven_speaker(self):
        self.assertEqual(self.run_with(True, True)[:2], ("switching", [1]))

    def test_by_hand_is_not_limited(self):
        self.assertEqual(self.run_with(False, False)[:2], ("switching", [1]))

    def test_a_new_playback_row_retries_a_refusal(self):
        import types
        from unittest import mock
        up, g = self.up, os.path.join(self.dir, "gate.json")
        ident = types.SimpleNamespace(unit="u1")
        with mock.patch.object(up, "GATE", g):
            self.gate_file({})
            k1 = up.refusal_key(ident)
            self.gate_file({"AID37": [self.row(["loud-step", "thermal-ramp"])]})
            self.assertNotEqual(k1, up.refusal_key(ident))

    def test_reads_the_shipped_gate_data(self):
        # The source tree's gate.json (installed by speakerguardd-v2 as
        # /usr/share/speakerguardd/gate.json): AID44, AID12, AID21, AID37, AID42 and AID49 are proven, AID50 not.
        up = self.up
        paths = up.gate_paths()[1:]
        self.assertTrue(os.path.isfile(paths[0]), paths)
        self.assertTrue(up.playback_proof(44, paths=paths))
        self.assertTrue(up.playback_proof(12, paths=paths))
        self.assertTrue(up.playback_proof(21, paths=paths))
        self.assertTrue(up.playback_proof(37, paths=paths))
        self.assertTrue(up.playback_proof(42, paths=paths))
        self.assertTrue(up.playback_proof(49, paths=paths))
        self.assertEqual(up.playback_proof(50, paths=paths), [])


if __name__ == "__main__":
    unittest.main()


class NoConfirmation(unittest.TestCase):
    """A run switches without a prompt or a flag, from a terminal or not (the
    boot unit); --i-understand-preview is still accepted and changes nothing."""

    def setUp(self):
        import io
        from aurora_speaker_upgrade import upgrade as up
        self.up, self.io = up, io
        from unittest import mock
        private = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(mock.patch.object(up, "SESSION_GRAPH", os.path.join(private, "graph")))
        self.scratch = os.path.join(private, "scratch")
        self.saved = (up.cmd_run, up.cmd_check, up.cmd_status, up.locked, os.geteuid, sys.stdin)
        self.ran = []
        for name in ("run", "check", "status"):
            setattr(up, f"cmd_{name}", (lambda n: lambda a: self.ran.append(n) or up.EXIT_OK)(name))
        import contextlib
        up.locked = contextlib.nullcontext
        os.geteuid = lambda: 0
        sys.stdin = io.StringIO("")          # not a TTY

    def tearDown(self):
        up = self.up
        up.cmd_run, up.cmd_check, up.cmd_status, up.locked, os.geteuid, sys.stdin = self.saved

    def main(self, *argv):
        import contextlib
        err = self.io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = self.up.main(list(argv) + ["--scratch", self.scratch])
        return rc, err.getvalue()

    def test_non_interactive_run_switches(self):
        for argv in (["run"], ["run", "--at-boot"], ["run", "--i-understand-preview"],
                     ["run", "--at-boot", "--i-understand-preview"]):
            self.ran.clear()
            rc, err = self.main(*argv)
            self.assertEqual((rc, self.ran), (self.up.EXIT_OK, ["run"]), argv)
            self.assertNotIn("PREVIEW", err.upper(), argv)

    def test_other_commands_unchanged(self):
        for argv, name in ((["--check"], "check"), (["status"], "status"), (["run", "--no-switch"], "run")):
            self.ran.clear()
            rc, _ = self.main(*argv)
            self.assertEqual((rc, self.ran), (self.up.EXIT_OK, [name]), argv)

    def test_revert_is_refused_and_changes_nothing(self):
        """--revert / --purge went with the older protection: old scripts get
        a clear refusal (exit 1) and nothing runs, root or not."""
        for argv in (["--revert"], ["--revert", "--purge"], ["--purge"], ["revert"]):
            for euid in (0, 1000):
                os.geteuid = lambda e=euid: e
                self.ran.clear()
                rc, err = self.main(*argv)
                self.assertEqual((rc, self.ran), (self.up.EXIT_REFUSED, []), argv)
                self.assertIn("--revert was removed", err)
                self.assertIn("no older one to go back to", err)
                self.assertIn("Nothing changed", err)


class LockLoserKeepsScratch(unittest.TestCase):
    """An invocation refused at the lock leaves the scratch directory to the
    one that holds the lock; the holder still removes it when it is done."""

    def setUp(self):
        import tempfile
        from aurora_speaker_upgrade import upgrade as up
        self.up = up
        self.saved = (up.LOCK, up.cmd_check, os.geteuid)
        self.d = tempfile.mkdtemp()
        from unittest import mock
        self.enterContext(mock.patch.object(up, "SESSION_GRAPH", os.path.join(self.d, "graph")))
        for command in ("cmd_run", "cmd_collect", "cmd_interface_apply"):
            self.enterContext(mock.patch.object(up, command, side_effect=AssertionError("unexpected invocation")))
        up.LOCK = os.path.join(self.d, "lock")
        self.scratch = os.path.join(self.d, "scratch")
        os.geteuid = lambda: 0

    def tearDown(self):
        import shutil
        self.up.LOCK, self.up.cmd_check, os.geteuid = self.saved
        shutil.rmtree(self.d, ignore_errors=True)

    def main(self, *argv):
        with contextlib.redirect_stderr(__import__("io").StringIO()) as err:
            rc = self.up.main(list(argv) + ["--scratch", self.scratch])
        return rc, err.getvalue()

    def test_refused_at_the_lock_keeps_the_holders_scratch(self):
        import fcntl
        up = self.up
        up.cmd_check = lambda a: self.fail("a refused invocation ran its command")
        stage = os.path.join(self.scratch, "scratch-x", "stage-y")
        os.makedirs(stage)
        fd = os.open(up.LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)          # the running invocation
            for cmd in ("check", "run", "collect", "interface-apply"):
                argv = [cmd] + (["--out", os.path.join(self.d, "out")] if cmd == "collect" else [])
                rc, err = self.main(*argv)
                self.assertEqual(rc, up.EXIT_RETRY, cmd)
                self.assertIn("another aurora-speaker-upgrade is running", err)
                self.assertTrue(os.path.isdir(stage), cmd)
        finally:
            os.close(fd)

    def test_interface_apply_cannot_bypass_recovery(self):
        up = self.up
        os.mkdir(up.SESSION_GRAPH)
        with open(os.path.join(up.SESSION_GRAPH, "session.stopped"), "w") as record:
            record.write("synthetic")
        rc, err = self.main("interface-apply")
        self.assertEqual(rc, up.EXIT_RETRY)
        self.assertIn("recovery pending", err)
        up.cmd_interface_apply.assert_not_called()

    def test_lock_holder_removes_its_scratch(self):
        up = self.up

        def check(a):
            os.makedirs(os.path.join(a.scratch, "scratch-x"))
            return up.EXIT_OK
        up.cmd_check = check
        rc, _ = self.main("check")
        self.assertEqual(rc, up.EXIT_OK)
        self.assertFalse(os.path.lexists(self.scratch))
