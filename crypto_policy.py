# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Robi (@robi44610)
"""crypto_policy.py - jedyne miejsce wyboru algorytmow Szlabanu.

Zmiana prymitywu = zmiana tutaj + nowy identyfikator w naglowku vN:alg:kID.
Nieznana wersja albo algorytm = fail closed (szcrypto.decrypt / verify_mac).
"""

# Naglowek zapisany przy kazdym szyfrogramie i MAC: "v1:xc20p:k1", "v1:hs512:k1:<hex>"
HDR_VERSION = "v1"

# AEAD at rest (Blue Team). 256-bit klucz — wystarczajacy wobec Grovera.
AEAD_ALG_ID = "xc20p"
AEAD_ALG_NAME = "xchacha20poly1305-ietf"
AEAD_KEYBITS = 256
AEAD_NONCE_BYTES = 24
AEAD_ALGS = {("v1", "xc20p"): AEAD_ALG_NAME}

# MAC kluczy podgladu pulapek.
MAC_ALG_ID = "hs512"
MAC_ALG_NAME = "hmac-sha512"
MAC_KEYBITS = 256
MAC_BYTES = 64
MAC_ALGS = {("v1", "hs512"): MAC_ALG_NAME}

# KDF z klucza danych do osobnych podkluczy AEAD / HMAC.
KDF_NAME = "crypto_kdf"
KDF_CTX_AEAD = b"SZLAEAD1"
KDF_CTX_HMAC = b"SZLAHMAC"
KDF_KEYBYTES = 32
KDF_SUBKEY_ID = 1

# Argon2id: brak hasel/PIN-ow w aplikacji. Gdyby doszly — tylko ten profil.
PWHASH_ALG = "argon2id"
PWHASH_ENABLED = False
PWHASH_NOTE = "Szlaban nie przechowuje hasel ani PIN-ow; Argon2id nie jest uzywany."

# Zewnetrzny mandat Binance — nie zmieniamy.
BINANCE_HMAC = "hmac-sha256"

# Hashe identyfikacyjne (nie chronia sekretow).
FILE_ID_HASHES = ("sha256", "sha1", "md5")  # MD5/SHA-1 tylko do wyswietlenia / VT
ADDRESS_FINGERPRINT = "sha256"              # baseline adresow wyplat w przegladarce

# CSPRNG
CSPRNG = "os.urandom / secrets / libsodium randombytes"

# FIPS 203/204/205 (ML-KEM / ML-DSA / SLH-DSA): brak w libsodium 1.0.18 i PyNaCl 1.6.x.
# Gdy biblioteka je doda, nowy algorytm dostanie nowy id w AEAD_ALGS / MAC_ALGS
# albo osobny rejestr podpisow — format naglowka zostaje.
FIPS_PQ_NOTE = (
    "libsodium 1.0.18 and PyNaCl 1.6.x do not implement FIPS 203/204/205. "
    "Future hybrid TLS/signatures need a library that does (e.g. OpenSSL 3.5+ "
    "for ML-KEM/ML-DSA, or a later libsodium/PyNaCl release). No app-owned "
    "asymmetric signatures or key exchange exist today."
)
