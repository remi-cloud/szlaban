# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Robi (@robi44610)
"""szcrypto.py - libsodium: AEAD (XChaCha20-Poly1305-IETF), HMAC-SHA512, crypto_kdf.

Zrodlo klucza danych jest wymienne (KeyProvider). Teraz: EnvKeyProvider czyta
SZLABAN_MASTER_KEY (32 bajty, base64). Pozniej: KMS envelope encryption —
dostawca odpakuje DEK kluczem KEK z KMS. Szyfrogram i MAC niosa tylko `kid`,
wiec zmiana dostawcy nie wymaga zmiany formatu danych. KMS nie jest podlaczone.

Z klucza danych crypto_kdf wyprowadza OSOBNE podklucze:
  kontekst SZLAEAD1 -> klucz AEAD
  kontekst SZLAHMAC -> klucz HMAC-SHA512
Podpis Binance (HMAC-SHA256) zostaje bez zmian - to protokol zewnetrzny.

PyNaCl udostepnia AEAD. HMAC-SHA512 i crypto_kdf wolamy z libsodium (PyNaCl ich nie eksportuje).
"""
from __future__ import print_function

import base64
import ctypes
import ctypes.util
import hashlib
import os
import sys

import crypto_policy as policy

ALG = policy.AEAD_ALG_NAME
ENC_VERSION = 1
HDR_VERSION = policy.HDR_VERSION
AEAD_ALG_ID = policy.AEAD_ALG_ID
MAC_ALG_ID = policy.MAC_ALG_ID
AEAD_ALGS = policy.AEAD_ALGS
MAC_ALGS = policy.MAC_ALGS
KDF_CTX_AEAD = policy.KDF_CTX_AEAD
KDF_CTX_HMAC = policy.KDF_CTX_HMAC
AEAD_KEYBYTES = policy.AEAD_KEYBITS // 8
AEAD_NPUBBYTES = policy.AEAD_NONCE_BYTES
HMAC_BYTES = policy.MAC_BYTES
HMAC_KEYBYTES = policy.MAC_KEYBITS // 8
KDF_KEYBYTES = policy.KDF_KEYBYTES
KDF_SUBKEY_ID = policy.KDF_SUBKEY_ID

_sodium = None
_sodium_failed = False
_nacl_aead = None
_nacl_failed = False
_provider = None


class CryptoError(Exception):
    pass


class KeyProvider(object):
    """Dostawca 32-bajtowych kluczy danych, indeksowanych przez `kid`.

    Kazdy szyfrogram AEAD ma naglowek `v1:xc20p:k<kid>`; kazdy MAC ma `v1:hs512:k<kid>:<hex>`.
    encrypt/decrypt/HMAC pytaja wylacznie ten interfejs — nie czytaja env bezposrednio.
    """

    def current_kid(self):
        raise NotImplementedError

    def data_key(self, kid):
        """Zwraca 32 bajty albo None. Nigdy nie loguje klucza."""
        raise NotImplementedError

    def configured(self):
        key = self.data_key(self.current_kid())
        return isinstance(key, (bytes, bytearray)) and len(key) == KDF_KEYBYTES

    def reload(self):
        return None

    def status(self):
        """Krotki opis do logu startowego (bez materialu klucza)."""
        if self.configured():
            return "ok"
        return "missing"


class EnvKeyProvider(KeyProvider):
    """Biezacy dostawca: klucz danych z env. To NIE jest KEK; env trzyma sam DEK."""

    def __init__(self):
        self._keys = {}
        self._kid = "1"
        self._raw_current = None
        self.reload()

    def reload(self):
        self._raw_current = os.environ.get("SZLABAN_MASTER_KEY")
        kid = (os.environ.get("SZLABAN_MASTER_KEY_ID") or "1").strip()
        if not kid or len(kid) > 32 or not all(c.isalnum() or c in "-_" for c in kid):
            kid = "1"
        self._kid = kid
        keys = {}
        cur = _b64decode_key(self._raw_current or "")
        if cur:
            keys[kid] = cur
        raw_old = os.environ.get("SZLABAN_MASTER_KEYS_OLD") or ""
        for part in raw_old.split(","):
            part = part.strip()
            if not part or ":" not in part:
                continue
            old_kid, _, b64 = part.partition(":")
            old_kid = old_kid.strip()
            key = _b64decode_key(b64)
            if old_kid and key and old_kid != kid:
                keys[old_kid] = key
        self._keys = keys

    def current_kid(self):
        return self._kid

    def data_key(self, kid):
        return self._keys.get(str(kid))

    def status(self):
        if self.configured():
            return "ok"
        if self._raw_current:
            return "invalid"
        return "missing"


class StaticKeyProvider(KeyProvider):
    """Klucze w pamieci. Uzywane w testach; ten sam kontrakt co przyszly cache DEK po unwrap KMS."""

    def __init__(self, keys, current):
        self._keys = {}
        for kid, key in (keys or {}).items():
            if isinstance(key, str):
                key = _b64decode_key(key)
            if not isinstance(key, (bytes, bytearray)) or len(key) != KDF_KEYBYTES:
                raise CryptoError("bad_master")
            self._keys[str(kid)] = bytes(key)
        self._kid = str(current)

    def current_kid(self):
        return self._kid

    def data_key(self, kid):
        return self._keys.get(str(kid))


class KmsEnvelopeKeyProvider(KeyProvider):
    """Miejsce na pozniejsze envelope encryption.

    Docelowo: dla kazdego `kid` dostawca trzyma owinięty DEK, a cloud KMS
    (KEK) robi unwrap. Rekordy na dysku nadal maja tylko `kid` + nonce +
    szyfrogram — bez zmiany formatu. Ta klasa celowo nie laczy sie z KMS.
    """

    def __init__(self, *args, **kwargs):
        raise CryptoError("kms_envelope_not_implemented")

    def current_kid(self):
        raise CryptoError("kms_envelope_not_implemented")

    def data_key(self, kid):
        raise CryptoError("kms_envelope_not_implemented")


def get_key_provider():
    global _provider
    if _provider is None:
        _provider = EnvKeyProvider()
    return _provider


def set_key_provider(provider):
    """Podmiana dostawcy (testy albo przyszle KMS). None przywraca EnvKeyProvider."""
    global _provider
    _provider = EnvKeyProvider() if provider is None else provider
    return _provider


def _log_safe(msg):
    print(msg, file=sys.stderr, flush=True)


def _load_nacl():
    global _nacl_aead, _nacl_failed
    if _nacl_aead is not None or _nacl_failed:
        return _nacl_aead
    try:
        from nacl.bindings import (  # noqa: WPS433
            crypto_aead_xchacha20poly1305_ietf_decrypt,
            crypto_aead_xchacha20poly1305_ietf_encrypt,
        )
        _nacl_aead = (crypto_aead_xchacha20poly1305_ietf_encrypt,
                      crypto_aead_xchacha20poly1305_ietf_decrypt)
        return _nacl_aead
    except Exception:
        _nacl_failed = True
        return None


def _load_sodium():
    global _sodium, _sodium_failed
    if _sodium is not None or _sodium_failed:
        return _sodium
    names = []
    found = ctypes.util.find_library("sodium")
    if found:
        names.append(found)
    names.extend(["libsodium.so.23", "libsodium.so", "libsodium.dylib", "sodium"])
    lib = None
    for name in names:
        try:
            lib = ctypes.cdll.LoadLibrary(name)
            break
        except OSError:
            lib = None
    if lib is None:
        _sodium_failed = True
        return None
    try:
        lib.sodium_init()
        lib.crypto_kdf_derive_from_key.argtypes = [
            ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint64,
            ctypes.c_char_p, ctypes.c_void_p]
        lib.crypto_kdf_derive_from_key.restype = ctypes.c_int
        lib.crypto_auth_hmacsha512.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p]
        lib.crypto_auth_hmacsha512.restype = ctypes.c_int
        lib.crypto_auth_hmacsha512_verify.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p]
        lib.crypto_auth_hmacsha512_verify.restype = ctypes.c_int
        lib.sodium_memcmp.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        lib.sodium_memcmp.restype = ctypes.c_int
    except AttributeError:
        _sodium_failed = True
        return None
    _sodium = lib
    return _sodium


def sodium_available():
    return _load_sodium() is not None and _load_nacl() is not None


def _b64decode_key(raw):
    if not raw or not isinstance(raw, str):
        return None
    try:
        key = base64.b64decode(raw.strip(), validate=True)
    except (ValueError, TypeError):
        try:
            key = base64.b64decode(raw.strip())
        except (ValueError, TypeError):
            return None
    if len(key) != KDF_KEYBYTES:
        return None
    return key


def current_kid():
    return get_key_provider().current_kid()


def reload_keys():
    """Przeladowuje biezacy KeyProvider. Nie loguje wartosci kluczy."""
    provider = get_key_provider()
    provider.reload()
    return provider


def master_key_configured():
    return get_key_provider().configured() and sodium_available()


def is_production():
    return bool(os.environ.get("RENDER") or os.environ.get("SZLABAN_ENV") == "production")


def master_for(kid):
    return get_key_provider().data_key(str(kid))


def kdf_subkey(master, context, subkey_len=32, subkey_id=KDF_SUBKEY_ID):
    lib = _load_sodium()
    if lib is None:
        raise CryptoError("libsodium_unavailable")
    if not isinstance(master, (bytes, bytearray)) or len(master) != KDF_KEYBYTES:
        raise CryptoError("bad_master")
    if not isinstance(context, (bytes, bytearray)) or len(context) != 8:
        raise CryptoError("bad_context")
    out = ctypes.create_string_buffer(subkey_len)
    rc = lib.crypto_kdf_derive_from_key(
        out, subkey_len, ctypes.c_uint64(subkey_id), bytes(context), bytes(master))
    if rc != 0:
        raise CryptoError("kdf_failed")
    return out.raw


def aead_key(kid=None):
    kid = current_kid() if kid is None else str(kid)
    master = master_for(kid)
    if not master:
        return None
    return kdf_subkey(master, KDF_CTX_AEAD, AEAD_KEYBYTES)


def hmac_key(kid=None):
    kid = current_kid() if kid is None else str(kid)
    master = master_for(kid)
    if not master:
        return None
    return kdf_subkey(master, KDF_CTX_HMAC, HMAC_KEYBYTES)


def keys_are_separated():
    """Sanity: AEAD key, HMAC key and master key are all different."""
    kid = current_kid()
    master = master_for(kid)
    if not master:
        return False
    ak, hk = aead_key(kid), hmac_key(kid)
    return ak != master and hk != master and ak != hk


def _random_nonce():
    return os.urandom(AEAD_NPUBBYTES)


def make_header(alg_id, kid, version=HDR_VERSION):
    kid = str(kid)
    if not kid or ":" in kid or len(kid) > 32:
        raise CryptoError("bad_kid")
    return "%s:%s:k%s" % (version, alg_id, kid)


def parse_header(header):
    """Zwraca (version, alg_id, kid). Zly format = CryptoError."""
    if not isinstance(header, str):
        raise CryptoError("missing_header")
    parts = header.split(":")
    if len(parts) != 3 or not parts[2].startswith("k") or len(parts[2]) < 2:
        raise CryptoError("bad_header")
    version, alg_id, kid = parts[0], parts[1], parts[2][1:]
    if not version or not alg_id or not kid:
        raise CryptoError("bad_header")
    return version, alg_id, kid


def _blob_header(blob):
    if isinstance(blob, dict) and blob.get("h"):
        return blob.get("h")
    # Migracja: wczesny format tej galezi {kid,n,c} bez naglowka = v1:xc20p:k<kid>
    if isinstance(blob, dict) and blob.get("kid") and blob.get("n") and blob.get("c") and "h" not in blob:
        return make_header(AEAD_ALG_ID, blob.get("kid"))
    raise CryptoError("missing_header")


def encrypt(plaintext, ad, kid=None):
    """Zwraca dict {h, n, c}. h = 'v1:xc20p:k<kid>'. Nonce 24 B przy kazdym zapisie."""
    pair = _load_nacl()
    if pair is None:
        raise CryptoError("pynacl_unavailable")
    kid = current_kid() if kid is None else str(kid)
    header = make_header(AEAD_ALG_ID, kid)
    version, alg_id, hdr_kid = parse_header(header)
    if (version, alg_id) not in AEAD_ALGS or hdr_kid != kid:
        raise CryptoError("unknown_alg")
    key = aead_key(kid)
    if not key:
        raise CryptoError("no_key")
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    if isinstance(ad, str):
        ad = ad.encode("utf-8")
    # Naglowek w AD: podmiana alg/wersji/kid psuje uwierzytelnienie.
    ad = (ad or b"") + b"|h=" + header.encode("ascii")
    nonce = _random_nonce()
    ct = pair[0](plaintext, ad, nonce, key)
    return {"h": header, "n": base64.b64encode(nonce).decode("ascii"),
            "c": base64.b64encode(ct).decode("ascii")}


def decrypt(blob, ad):
    """Odszyfrowuje {h, n, c}. Nieznana wersja lub algorytm = fail closed."""
    pair = _load_nacl()
    if pair is None:
        raise CryptoError("pynacl_unavailable")
    if not isinstance(blob, dict):
        raise CryptoError("bad_blob")
    header = _blob_header(blob)
    version, alg_id, kid = parse_header(header)
    if (version, alg_id) not in AEAD_ALGS:
        raise CryptoError("unknown_alg")
    key = aead_key(kid)
    if not key:
        raise CryptoError("unknown_kid")
    try:
        nonce = base64.b64decode(blob.get("n") or "", validate=True)
        ct = base64.b64decode(blob.get("c") or "", validate=True)
    except (ValueError, TypeError):
        raise CryptoError("bad_encoding")
    if len(nonce) != AEAD_NPUBBYTES:
        raise CryptoError("bad_nonce")
    if isinstance(ad, str):
        ad = ad.encode("utf-8")
    ad = (ad or b"") + b"|h=" + header.encode("ascii")
    try:
        return pair[1](ct, ad, nonce, key)
    except Exception:
        raise CryptoError("decrypt_failed")


def hmac_sha512(message, kid=None):
    lib = _load_sodium()
    if lib is None:
        raise CryptoError("libsodium_unavailable")
    kid = current_kid() if kid is None else str(kid)
    header = make_header(MAC_ALG_ID, kid)
    version, alg_id, hdr_kid = parse_header(header)
    if (version, alg_id) not in MAC_ALGS or hdr_kid != kid:
        raise CryptoError("unknown_alg")
    key = hmac_key(kid)
    if not key:
        raise CryptoError("no_key")
    if isinstance(message, str):
        message = message.encode("utf-8")
    out = ctypes.create_string_buffer(HMAC_BYTES)
    rc = lib.crypto_auth_hmacsha512(out, message, len(message), key)
    if rc != 0:
        raise CryptoError("hmac_failed")
    return out.raw


def format_mac(mac, kid=None):
    kid = current_kid() if kid is None else str(kid)
    if isinstance(mac, str):
        hexmac = mac
    else:
        hexmac = bytes(mac).hex()
    return "%s:%s" % (make_header(MAC_ALG_ID, kid), hexmac)


def parse_mac(stored):
    """Zwraca (version, alg_id, kid, mac_bytes). Legacy hmac512:<kid>:<hex> tez."""
    if not isinstance(stored, str):
        raise CryptoError("bad_mac")
    if stored.startswith("hmac512:"):
        parts = stored.split(":", 2)
        if len(parts) != 3:
            raise CryptoError("bad_mac")
        stored = "%s:%s" % (make_header(MAC_ALG_ID, parts[1]), parts[2])
    parts = stored.split(":", 3)
    if len(parts) != 4:
        raise CryptoError("bad_mac")
    header = ":".join(parts[:3])
    version, alg_id, kid = parse_header(header)
    try:
        mac = bytes.fromhex(parts[3])
    except ValueError:
        raise CryptoError("bad_mac")
    return version, alg_id, kid, mac


def hmac_sha512_verify(message, mac, kid=None):
    """Stala czasowo weryfikacja HMAC-SHA512 (crypto_auth_hmacsha512_verify)."""
    lib = _load_sodium()
    if lib is None:
        return False
    if kid is None:
        kid = current_kid()
    key = hmac_key(kid)
    if not key:
        return False
    if isinstance(message, str):
        message = message.encode("utf-8")
    if isinstance(mac, str):
        try:
            mac = bytes.fromhex(mac)
        except ValueError:
            return False
    if not isinstance(mac, (bytes, bytearray)) or len(mac) != HMAC_BYTES:
        return False
    rc = lib.crypto_auth_hmacsha512_verify(bytes(mac), message, len(message), key)
    return rc == 0


def verify_mac(message, stored):
    """Dispatch po naglowku MAC. Nieznana wersja lub algorytm = False (fail closed)."""
    try:
        version, alg_id, kid, mac = parse_mac(stored)
    except CryptoError:
        return False, False, None
    if (version, alg_id) not in MAC_ALGS:
        return False, False, None
    ok = hmac_sha512_verify(message, mac, kid)
    stale = ok and kid != current_kid()
    return ok, stale, kid


def token_ad(tid, kid):
    return "szlaban|blueteam|token|%s|kid=%s|v=%d" % (tid, kid, ENC_VERSION)


def decoys_ad(kid):
    return "szlaban|blueteam|decoys|kid=%s|v=%d" % (kid, ENC_VERSION)


def startup_check(log):
    """Loguje stan klucza. Nigdy nie wypisuje klucza. Zwraca True gdy mozna szyfrowac."""
    # Domyslnie EnvKeyProvider; test albo przyszle KMS moga podmienic dostawce.
    if _provider is None:
        set_key_provider(EnvKeyProvider())
    reload_keys()
    provider = get_key_provider()
    libs = sodium_available()
    st = provider.status()
    if provider.configured() and libs:
        log("data key ok via %s (kid=%s); Blue Team store encrypted at rest." % (
            type(provider).__name__, current_kid()))
        return True
    if st == "invalid":
        log("ERROR: SZLABAN_MASTER_KEY is set but invalid (need 32 bytes, base64). "
            "Refusing to write Blue Team secrets in plaintext.")
    elif not libs:
        log("ERROR: libsodium/PyNaCl unavailable. Refusing to write Blue Team secrets in plaintext.")
    elif is_production():
        log("ERROR: SZLABAN_MASTER_KEY is missing in production. "
            "Refusing to write Blue Team secrets in plaintext. "
            "Generate with: python3 szcrypto.py generate")
    else:
        log("SZLABAN_MASTER_KEY not set: Blue Team data stays in memory only (not written to disk).")
    return False


# Crockford base32: bez I, L, O, U — latwiej przepisac recznie.
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CROCKFORD_MAP = {c: i for i, c in enumerate(_CROCKFORD)}
_CROCKFORD_MAP.update({"O": 0, "I": 1, "L": 1})
PAPER_DATA_CHARS = 52   # 32 bajty
PAPER_SUM_CHARS = 4     # 20 bitow sumy kontrolnej z SHA-256
PAPER_CHARS = PAPER_DATA_CHARS + PAPER_SUM_CHARS


def key_fingerprint(key):
    """Krotki odcisk do porownania z kartka. Nie sluzy do odtworzenia klucza."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != KDF_KEYBYTES:
        raise CryptoError("bad_master")
    return hashlib.sha256(bytes(key)).hexdigest()[:8]


def _crockford_encode(data):
    bits = 0
    acc = 0
    out = []
    for byte in bytearray(data):
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(_CROCKFORD[(acc >> bits) & 31])
            acc &= (1 << bits) - 1 if bits else 0
    if bits:
        out.append(_CROCKFORD[(acc << (5 - bits)) & 31])
    return "".join(out)


def _crockford_decode(text, nbytes):
    acc = 0
    bits = 0
    out = bytearray()
    for ch in text:
        if ch not in _CROCKFORD_MAP:
            raise CryptoError("bad_paper_char")
        acc = (acc << 5) | _CROCKFORD_MAP[ch]
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 255)
            acc &= (1 << bits) - 1 if bits else 0
    if len(out) != nbytes:
        raise CryptoError("bad_paper_length")
    if bits and acc != 0:
        raise CryptoError("bad_paper_padding")
    return bytes(out)


def _paper_checksum(key):
    return _crockford_encode(hashlib.sha256(bytes(key)).digest()[:3])[:PAPER_SUM_CHARS]


def paper_encode(key):
    """Zwraca grupy po 4 znaki: dane + suma kontrolna. Nie zapisuje na dysk."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != KDF_KEYBYTES:
        raise CryptoError("bad_master")
    raw = _crockford_encode(key) + _paper_checksum(key)
    if len(raw) != PAPER_CHARS:
        raise CryptoError("paper_encode_failed")
    groups = [raw[i:i + 4] for i in range(0, len(raw), 4)]
    lines = ["-".join(groups[i:i + 4]) for i in range(0, len(groups), 4)]
    return "\n".join(lines)


def _normalize_paper(text):
    chars = []
    for ch in (text or "").upper():
        if ch in " \t\r\n-":
            continue
        if ch in _CROCKFORD_MAP:
            # zachowaj oryginalna litere; dekodowanie zmapuje O/I/L
            chars.append(ch)
        elif ch.isalnum():
            raise CryptoError("bad_paper_char")
    return "".join(chars)


def paper_decode(text, fingerprint=None):
    """Odtwarza 32-bajtowy klucz z formy papierowej. Literowka = CryptoError."""
    raw = _normalize_paper(text)
    if len(raw) != PAPER_CHARS:
        raise CryptoError("bad_paper_length")
    data, checksum = raw[:PAPER_DATA_CHARS], raw[PAPER_DATA_CHARS:]
    key = _crockford_decode(data, KDF_KEYBYTES)
    expect = _paper_checksum(key)
    # stala czasowo; suma jest krotka, ale nie wypisujemy klucza przy bledzie
    if not _consteq(checksum, expect):
        raise CryptoError("checksum_mismatch")
    if fingerprint:
        fp = "".join(c for c in fingerprint.lower() if c in "0123456789abcdef")
        if fp and not _consteq(fp, key_fingerprint(key)):
            raise CryptoError("fingerprint_mismatch")
    return key


def _consteq(a, b):
    if not isinstance(a, str) or not isinstance(b, str) or len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a.encode("ascii"), b.encode("ascii")):
        acc |= x ^ y
    return acc == 0


def format_backup(key):
    """Tekst kopii papierowej. Wolajacy wypisuje go raz na stdout; nie logowac."""
    b64 = base64.b64encode(bytes(key)).decode("ascii")
    fp = key_fingerprint(key)
    paper = paper_encode(key)
    return (
        "Szlaban master key — write this down by hand. Do not save to a file, chat or log.\n"
        "Wklej tylko linie base64 do Render jako SZLABAN_MASTER_KEY.\n"
        "\n"
        "base64: %s\n"
        "fingerprint: %s\n"
        "paper:\n"
        "%s\n"
        "\n"
        "Restore: python3 szcrypto.py restore\n"
        "Przepisz forme paper i fingerprint. Literowka zostanie odrzucona.\n"
    ) % (b64, fp, paper)


def parse_restore_input(text):
    """Wyciaga forme paper i opcjonalny fingerprint z wklejonego tekstu."""
    fingerprint = None
    paper_lines = []
    in_paper = False
    saw_label = False
    for line in (text or "").splitlines():
        s = line.strip()
        low = s.lower()
        if low.startswith("fingerprint:"):
            fingerprint = s.split(":", 1)[1].strip()
            saw_label = True
            in_paper = False
            continue
        if low.startswith("paper:"):
            in_paper = True
            saw_label = True
            rest = s.split(":", 1)[1].strip()
            if rest:
                paper_lines.append(rest)
            continue
        if low.startswith("base64:") or low.startswith("szlaban ") or low.startswith("wklej ") \
                or low.startswith("restore:") or low.startswith("przepisz "):
            in_paper = False
            saw_label = True
            continue
        if in_paper or not saw_label:
            if s:
                paper_lines.append(s)
    paper = "\n".join(paper_lines)
    if not paper.strip():
        raise CryptoError("bad_paper_length")
    return paper, fingerprint


def generate_key():
    return os.urandom(KDF_KEYBYTES)


def _cli_generate():
    key = generate_key()
    # Tylko stdout. Zadnego logu, zadnego pliku.
    sys.stdout.write(format_backup(key))
    sys.stdout.flush()
    return 0


def _cli_restore():
    raw = sys.stdin.read()
    try:
        paper, fingerprint = parse_restore_input(raw)
        key = paper_decode(paper, fingerprint)
    except CryptoError as e:
        code = str(e)
        if code == "checksum_mismatch":
            _log_safe("ERROR: checksum mismatch — check the handwritten copy for a typo.")
        elif code == "fingerprint_mismatch":
            _log_safe("ERROR: fingerprint mismatch — this paper form is not the key you fingerprinted.")
        elif code in ("bad_paper_char", "bad_paper_length", "bad_paper_padding"):
            _log_safe("ERROR: paper form is incomplete or has an invalid character. Check the handwritten copy.")
        else:
            _log_safe("ERROR: could not restore the key from the paper form.")
        return 1
    sys.stdout.write("base64: %s\n" % base64.b64encode(key).decode("ascii"))
    sys.stdout.write("fingerprint: %s\n" % key_fingerprint(key))
    sys.stdout.write("Set SZLABAN_MASTER_KEY to the base64 value. Do not save this output to logs.\n")
    return 0


def _cli_reencrypt():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import blueteam  # noqa: WPS433
    reload_keys()
    if not master_key_configured():
        _log_safe("reencrypt: SZLABAN_MASTER_KEY missing or crypto unavailable")
        return 2
    n = blueteam.reencrypt_store()
    if n is None:
        _log_safe("reencrypt: failed (unreadable store or decrypt error); file left unchanged")
        return 1
    _log_safe("reencrypt: wrote %d encrypted record(s) with kid=%s" % (n, current_kid()))
    return 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "reencrypt":
        sys.exit(_cli_reencrypt())
    if cmd in ("generate", "genkey"):
        sys.exit(_cli_generate())
    if cmd == "restore":
        sys.exit(_cli_restore())
    _log_safe("usage: python3 szcrypto.py generate|restore|reencrypt")
    sys.exit(2)
