# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Robi (@robi44610)
"""Testy AEAD + HMAC-SHA512:  python3 -m unittest tests/test_szcrypto.py"""
import base64
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import blueteam as B  # noqa: E402
import szcrypto as C  # noqa: E402

KEY1 = base64.b64encode(b"A" * 32).decode("ascii")
KEY2 = base64.b64encode(b"B" * 32).decode("ascii")
WRONG = base64.b64encode(b"C" * 32).decode("ascii")


def _set_key(key, kid="1", old=None):
    os.environ["SZLABAN_MASTER_KEY"] = key
    os.environ["SZLABAN_MASTER_KEY_ID"] = kid
    if old is None:
        os.environ.pop("SZLABAN_MASTER_KEYS_OLD", None)
    else:
        os.environ["SZLABAN_MASTER_KEYS_OLD"] = old
    C.set_key_provider(None)
    C.reload_keys()


class SzcryptoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        B.DATA_DIR = self.tmp
        B.DATA_FILE = os.path.join(self.tmp, "blueteam.json")
        B._db = None
        B._store_locked = False
        B._legacy_plain = False
        B._rate.clear()
        _set_key(KEY1, "1")

    def test_round_trip(self):
        ad = C.token_ad("aabbccddeeff00112233", "1")
        blob = C.encrypt(b"secret-bytes", ad)
        self.assertEqual(C.decrypt(blob, ad), b"secret-bytes")
        self.assertEqual(len(base64.b64decode(blob["n"])), 24)
        self.assertEqual(blob["h"], "v1:xc20p:k1")
        self.assertEqual(set(blob), {"h", "n", "c"})

    def test_tampered_ciphertext_fails(self):
        ad = C.token_ad("aabbccddeeff00112233", "1")
        blob = C.encrypt(b"secret-bytes", ad)
        raw = bytearray(base64.b64decode(blob["c"]))
        raw[0] ^= 0x01
        blob["c"] = base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaises(C.CryptoError):
            C.decrypt(blob, ad)

    def test_wrong_ad_swapped_row_fails(self):
        blob = C.encrypt(b"row-a", C.token_ad("aaaaaaaaaaaaaaaaaaaa", "1"))
        with self.assertRaises(C.CryptoError):
            C.decrypt(blob, C.token_ad("bbbbbbbbbbbbbbbbbbbb", "1"))

    def test_wrong_key_fails(self):
        ad = C.token_ad("aabbccddeeff00112233", "1")
        blob = C.encrypt(b"secret-bytes", ad)
        _set_key(WRONG, "1")
        with self.assertRaises(C.CryptoError):
            C.decrypt(blob, ad)

    def test_nonce_uniqueness(self):
        ad = C.token_ad("aabbccddeeff00112233", "1")
        seen = set()
        cts = set()
        for _ in range(40):
            blob = C.encrypt(b"same-plaintext", ad)
            seen.add(blob["n"])
            cts.add(blob["c"])
        self.assertEqual(len(seen), 40)
        self.assertEqual(len(cts), 40)

    def test_kdf_separates_aead_and_hmac_keys(self):
        self.assertTrue(C.keys_are_separated())
        master = C.master_for("1")
        self.assertNotEqual(C.aead_key("1"), master)
        self.assertNotEqual(C.hmac_key("1"), master)
        self.assertNotEqual(C.aead_key("1"), C.hmac_key("1"))

    def test_hmac_constant_time_verify_and_tamper(self):
        mac = C.hmac_sha512("trap-view-key-value")
        self.assertEqual(len(mac), 64)
        self.assertTrue(C.hmac_sha512_verify("trap-view-key-value", mac))
        bad = bytearray(mac)
        bad[-1] ^= 0x01
        self.assertFalse(C.hmac_sha512_verify("trap-view-key-value", bytes(bad)))
        self.assertFalse(C.hmac_sha512_verify("other-key", mac))
        self.assertFalse(C.hmac_sha512_verify("trap-view-key-value", mac[:16]))

    def test_hmac_wrong_key_fails(self):
        mac = C.hmac_sha512("trap-view-key-value")
        _set_key(WRONG, "1")
        self.assertFalse(C.hmac_sha512_verify("trap-view-key-value", mac))

    def test_no_plaintext_disk_without_master_key(self):
        os.environ.pop("SZLABAN_MASTER_KEY", None)
        C.reload_keys()
        t = B.new_token("label-secret", "file")
        self.assertFalse(t["persistent"])
        self.assertFalse(os.path.isfile(B.DATA_FILE))
        B.record_hit(t["id"], "/restore", "203.0.113.77", "ua")
        self.assertFalse(os.path.isfile(B.DATA_FILE))
        v = B.view_token(t["id"], t["key"])
        self.assertEqual(v["hits"][0]["ip"], "203.0.113.77")

    def test_production_missing_key_logs_error(self):
        os.environ.pop("SZLABAN_MASTER_KEY", None)
        os.environ["RENDER"] = "true"
        C.reload_keys()
        buf = io.StringIO()
        try:
            with redirect_stderr(buf):
                ok = C.startup_check(lambda m: print(m, file=sys.stderr))
        finally:
            os.environ.pop("RENDER", None)
        self.assertFalse(ok)
        err = buf.getvalue()
        self.assertIn("SZLABAN_MASTER_KEY is missing in production", err)
        self.assertNotIn(KEY1, err)

    def test_migration_plaintext_and_sha256(self):
        tid = "0123456789abcdef0123"
        key = "legacyViewKey_legacyViewKey12"
        legacy = {
            "tokens": {tid: {"kh": B._khash_legacy(key), "created": 1, "label": "old",
                             "kind": "file", "hits": [{"ts": 1, "ua": "ua", "ip": "198.51.100.9", "path": "/x"}]}},
            "decoys": [{"ts": 1, "path": "/.env", "ua": "x", "ip": "192.0.2.x", "alias": False}],
        }
        with open(B.DATA_FILE, "w") as f:
            json.dump(legacy, f)
        B._db = None
        v = B.view_token(tid, key)
        self.assertIsNotNone(v)
        self.assertEqual(v["label"], "old")
        self.assertEqual(v["hits"][0]["ip"], "198.51.100.9")
        with open(B.DATA_FILE) as f:
            raw = f.read()
        self.assertNotIn(key, raw)
        self.assertNotIn("198.51.100.9", raw)
        self.assertNotIn(B._khash_legacy(key), raw)
        enc = json.loads(raw)
        self.assertEqual(enc["enc"], 1)
        B._db = None
        v2 = B.view_token(tid, key)
        self.assertEqual(v2["hits"][0]["ip"], "198.51.100.9")
        # po migracji weryfikator to HMAC, nie SHA-256
        rec = B._load()["tokens"][tid]
        self.assertTrue(rec["kh"].startswith("v1:hs512:k1:"))

    def test_wrong_key_does_not_clobber_store(self):
        t = B.new_token("keep", "file")
        B.record_hit(t["id"], "", "203.0.113.1", "ua")
        with open(B.DATA_FILE) as f:
            before = f.read()
        _set_key(WRONG, "1")
        B._db = None
        self.assertIsNone(B.view_token(t["id"], t["key"]))
        with open(B.DATA_FILE) as f:
            after = f.read()
        self.assertEqual(before, after)
        _set_key(KEY1, "1")
        B._db = None
        self.assertEqual(B.view_token(t["id"], t["key"])["label"], "keep")

    def test_reencrypt_rotation(self):
        t = B.new_token("rot", "file")
        B.record_hit(t["id"], "/r", "203.0.113.5", "ua")
        _set_key(KEY2, "2", old="1:" + KEY1)
        n = B.reencrypt_store()
        self.assertIsNotNone(n)
        with open(B.DATA_FILE) as f:
            enc = json.load(f)
        self.assertEqual(enc["kid"], "2")
        # HMAC starego kid nadal dziala dzieki KEYS_OLD; AEAD juz na kid 2
        B._db = None
        v = B.view_token(t["id"], t["key"])
        self.assertEqual(v["hits"][0]["ip"], "203.0.113.5")
        rec = B._load()["tokens"][t["id"]]
        self.assertTrue(rec["kh"].startswith("v1:hs512:k2:"))
        _set_key(KEY2, "2")  # bez starego klucza
        B._db = None
        self.assertIsNotNone(B.view_token(t["id"], t["key"]))

    def test_logs_have_no_plaintext_or_master_key(self):
        buf = io.StringIO()
        with redirect_stderr(buf):
            C.startup_check(lambda m: print(m, file=sys.stderr))
            t = B.new_token("nolog", "file")
            B.record_hit(t["id"], "/z", "203.0.113.88", "ua")
            B.view_token(t["id"], t["key"])
        logged = buf.getvalue()
        self.assertNotIn(KEY1, logged)
        self.assertNotIn(t["key"], logged)
        self.assertNotIn("203.0.113.88", logged)
        self.assertNotIn("nolog", logged)

    def test_hmac_stores_kid(self):
        mac = C.hmac_sha512("trap-view-key-value")
        stored = C.format_mac(mac, C.current_kid())
        self.assertTrue(stored.startswith("v1:hs512:k1:"))
        self.assertTrue(C.hmac_sha512_verify("trap-view-key-value", mac, "1"))
        ok, stale, kid = C.verify_mac("trap-view-key-value", stored)
        self.assertTrue(ok)
        self.assertFalse(stale)
        self.assertEqual(kid, "1")

    def test_key_provider_swap_keeps_ciphertext_format(self):
        ad = C.token_ad("aabbccddeeff00112233", "1")
        blob = C.encrypt(b"secret-bytes", ad)
        mac = C.hmac_sha512("trap-view-key-value", "1")
        # Ten sam DEK z innego dostawcy (jak przyszly unwrap KMS) — format bez zmian.
        C.set_key_provider(C.StaticKeyProvider({"1": b"A" * 32}, "1"))
        self.assertEqual(C.decrypt(blob, ad), b"secret-bytes")
        self.assertTrue(C.hmac_sha512_verify("trap-view-key-value", mac, "1"))
        blob2 = C.encrypt(b"again", ad)
        self.assertEqual(set(blob2), {"h", "n", "c"})
        self.assertEqual(blob2["h"], "v1:xc20p:k1")
        self.assertEqual(C.decrypt(blob2, ad), b"again")

    def test_kms_provider_not_wired(self):
        with self.assertRaises(C.CryptoError) as ctx:
            C.KmsEnvelopeKeyProvider()
        self.assertEqual(str(ctx.exception), "kms_envelope_not_implemented")
        self.assertIsInstance(C.get_key_provider(), C.EnvKeyProvider)

    def test_paper_round_trip(self):
        key = C.generate_key()
        paper = C.paper_encode(key)
        fp = C.key_fingerprint(key)
        restored = C.paper_decode(paper, fp)
        self.assertEqual(restored, key)
        self.assertEqual(C.paper_decode(paper.replace("-", " ").lower()), key)
        backup = C.format_backup(key)
        paper2, fp2 = C.parse_restore_input(backup)
        self.assertEqual(C.paper_decode(paper2, fp2), key)
        self.assertIn(base64.b64encode(key).decode("ascii"), backup)
        self.assertIn(fp, backup)

    def test_paper_typo_detected(self):
        key = b"K" * 32
        paper = C.paper_encode(key)
        chars = [c for c in paper if c not in "-\n"]
        # zmien jeden znak danych na inny z alfabetu
        alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
        orig = chars[3]
        chars[3] = alphabet[(alphabet.index(orig) + 1) % len(alphabet)]
        broken = "".join(chars)
        with self.assertRaises(C.CryptoError) as ctx:
            C.paper_decode(broken)
        self.assertEqual(str(ctx.exception), "checksum_mismatch")
        with self.assertRaises(C.CryptoError) as ctx:
            C.paper_decode(paper, "ffffffff")
        self.assertEqual(str(ctx.exception), "fingerprint_mismatch")
        with self.assertRaises(C.CryptoError):
            C.paper_decode(paper[:-4])  # za krotkie

    def test_generate_restore_cli_no_files(self):
        root = os.path.dirname(C.__file__)
        before = set(os.listdir(self.tmp))
        env = os.environ.copy()
        gen = subprocess.run(
            [sys.executable, os.path.join(root, "szcrypto.py"), "generate"],
            cwd=self.tmp, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(gen.returncode, 0, gen.stderr)
        self.assertEqual(gen.stderr, b"")
        out = gen.stdout.decode("utf-8")
        self.assertIn("base64:", out)
        self.assertIn("fingerprint:", out)
        self.assertIn("paper:", out)
        self.assertEqual(set(os.listdir(self.tmp)), before)
        rest = subprocess.run(
            [sys.executable, os.path.join(root, "szcrypto.py"), "restore"],
            cwd=self.tmp, env=env, input=gen.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertEqual(rest.returncode, 0, rest.stderr)
        b64_line = [ln for ln in out.splitlines() if ln.startswith("base64:")][0]
        self.assertIn(b64_line, rest.stdout.decode("utf-8"))
        self.assertEqual(set(os.listdir(self.tmp)), before)
        # literowka w CLI
        bad = out.replace("paper:\n", "paper:\nXXXX-", 1)
        bad_run = subprocess.run(
            [sys.executable, os.path.join(root, "szcrypto.py"), "restore"],
            cwd=self.tmp, env=env, input=bad.encode("utf-8"),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        self.assertNotEqual(bad_run.returncode, 0)
        err = bad_run.stderr.decode("utf-8")
        self.assertTrue("checksum" in err or "typ" in err or "incomplete" in err or "invalid" in err)
        self.assertNotIn(b64_line.split(":", 1)[1].strip(), err)
        self.assertEqual(bad_run.stdout, b"")

    def test_unknown_aead_alg_or_version_fails_closed(self):
        ad = C.token_ad("aabbccddeeff00112233", "1")
        blob = C.encrypt(b"secret-bytes", ad)
        bad_alg = dict(blob, h="v1:aesgcm:k1")
        with self.assertRaises(C.CryptoError) as ctx:
            C.decrypt(bad_alg, ad)
        self.assertEqual(str(ctx.exception), "unknown_alg")
        bad_ver = dict(blob, h="v9:xc20p:k1")
        with self.assertRaises(C.CryptoError) as ctx:
            C.decrypt(bad_ver, ad)
        self.assertEqual(str(ctx.exception), "unknown_alg")
        missing = {"n": blob["n"], "c": blob["c"]}
        with self.assertRaises(C.CryptoError):
            C.decrypt(missing, ad)

    def test_unknown_mac_alg_or_version_fails_closed(self):
        mac = C.hmac_sha512("trap-view-key-value")
        stored = C.format_mac(mac, "1")
        ok, _, _ = C.verify_mac("trap-view-key-value", stored)
        self.assertTrue(ok)
        self.assertFalse(C.verify_mac("trap-view-key-value", "v1:md5:k1:" + mac.hex())[0])
        self.assertFalse(C.verify_mac("trap-view-key-value", "v9:hs512:k1:" + mac.hex())[0])
        self.assertFalse(C.verify_mac("trap-view-key-value", "not-a-mac")[0])

    def test_legacy_hmac512_header_still_verifies(self):
        mac = C.hmac_sha512("trap-view-key-value", "1")
        legacy = "hmac512:1:" + mac.hex()
        ok, stale, kid = C.verify_mac("trap-view-key-value", legacy)
        self.assertTrue(ok)
        self.assertEqual(kid, "1")

    def test_policy_module_is_single_source(self):
        import crypto_policy as P
        self.assertEqual(C.AEAD_ALG_ID, P.AEAD_ALG_ID)
        self.assertEqual(C.MAC_ALG_ID, P.MAC_ALG_ID)
        self.assertEqual(C.AEAD_ALGS, P.AEAD_ALGS)
        self.assertFalse(P.PWHASH_ENABLED)
        self.assertEqual(P.BINANCE_HMAC, "hmac-sha256")

    def test_binance_hmac_sha256_untouched(self):
        # Podpis Binance zostaje HMAC-SHA256 w przegladarce; modul crypto go nie rusza.
        root = os.path.dirname(C.__file__)
        with open(os.path.join(root, "static", "bg-core.js"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("HMAC", src)
        self.assertIn("SHA-256", src)
        with open(os.path.join(root, "binance_relay.py"), encoding="utf-8") as f:
            relay = f.read()
        self.assertIn("HMAC-SHA256", relay)


if __name__ == "__main__":
    unittest.main()
