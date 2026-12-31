<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 Robi (@robi44610) -->
# Szlaban — cryptographic inventory / inwentarz kryptograficzny

PQ-migration checklist for this repository. Algorithm choice lives only in
[`crypto_policy.py`](../crypto_policy.py). Implementation: [`szcrypto.py`](../szcrypto.py).

Quantum-risk ratings used below:

| Rating | Meaning |
|---|---|
| **PQ-adequate** | Symmetric primitive with ≥256-bit key or ≥256-bit hash; Grover leaves ≥128-bit security. |
| **Classical-OK** | Fine against classical attackers; not a long-term secret store. |
| **Harvest-now** | Asymmetric (RSA/ECDSA/ECDH). Traffic recorded today can be opened by a future CRQC. |
| **Legacy-ID** | Weak hash kept only as a public identifier, not for secrecy or authentication. |
| **N/A** | Not present. |

## 1. Long-lived confidential data (top priority)

| Data | Stored? | Protection | Priority |
|---|---|---|---|
| Binance API **secret** | **Never.** HMAC-SHA256 is computed in the browser (WebCrypto). The secret is not sent, logged or written. | Client-side only. | Top — already kept off the server. |
| Binance API **key** | In RAM only, for the duration of one relay request. | TLS in transit; not written to disk. | Top — no at-rest copy. |
| Blue Team trap view keys | Server stores only a MAC (`v1:hs512:k<kid>:…`). Plaintext key is shown once to the user. | HMAC-SHA512 with a KDF-derived key. | Top — verifier only. |
| Blue Team store (`DATA_DIR/blueteam.json`): labels, hit IPs, MACs | Yes, on disk. | **AEAD** XChaCha20-Poly1305-IETF, header `v1:xc20p:k<kid>`, AD binds row + header. | Top — covered by AEAD. |
| Master data key `SZLABAN_MASTER_KEY` | Env var + optional paper backup. Never in the DB or repo. | 32-byte CSPRNG key. | Top. |

There is no database of user API keys or wallet secrets. Nothing long-lived and confidential is stored in plaintext.

## 2. Inventory

| Use | Where | Algorithm | Quantum risk | Notes |
|---|---|---|---|---|
| TLS to users | Render + Cloudflare (platform) | TLS 1.2/1.3, typically ECDHE + AES-GCM | **Harvest-now** (ECDHE) | Not implemented in this repo. Hybrid ML-KEM is a platform/CDN task. |
| TLS to Binance / RPC / DefiLlama / blocklists | `binance_relay.py`, `scanner.py`, `forensics.py`, `cloudflare/worker.js` | Platform TLS | **Harvest-now** (ECDHE) | Same as above. Payloads are public chain data or a one-shot API key + HMAC. |
| AEAD at rest | `szcrypto.encrypt` / `blueteam.py` | XChaCha20-Poly1305-IETF, 256-bit key, 24-byte nonce | **PQ-adequate** | Header `v1:xc20p:k<kid>`. Unknown version/alg fails closed. |
| MAC of trap view keys | `blueteam._khash` | HMAC-SHA512, 256-bit KDF key | **PQ-adequate** | Header `v1:hs512:k<kid>:…`. Constant-time verify. |
| KDF | `szcrypto.kdf_subkey` | libsodium `crypto_kdf` (BLAKE2b) | **PQ-adequate** | Separate contexts `SZLAEAD1` / `SZLAHMAC`. |
| Key provider | `EnvKeyProvider` | 32-byte key from env | **PQ-adequate** | Later: KMS envelope (DEK wrapped by KEK). No KMS now. |
| Paper backup checksum / fingerprint | `szcrypto.paper_*` | SHA-256 | **PQ-adequate** | Typo detection, not a password hash. |
| Binance request signatures | `static/bg-core.js` (browser) | **HMAC-SHA256** | **PQ-adequate** (symmetric) | **External mandate.** Binance REST API requires HMAC-SHA256. Not changed. |
| Withdrawal-address baseline | `static/bg-core.js` | SHA-256 of public address fields | **Classical-OK** | Optional privacy hash in `localStorage`; addresses are public on the exchange account. |
| RE file identifiers | `re_static.py` | SHA-256 (canonical), SHA-1, MD5 | SHA-256 **PQ-adequate**; MD5/SHA-1 **Legacy-ID** | See §3. |
| Trap / token IDs | `blueteam.new_token` | `secrets.token_hex` / `token_urlsafe` | **PQ-adequate** | CSPRNG. |
| AEAD nonces, master key generation | `szcrypto` | `os.urandom` | **PQ-adequate** | CSPRNG. |
| Tarpit delay | `blueteam.tarpit` | `random.uniform` | **N/A** | Timing jitter only, not a secret. |
| Passwords / PINs / Argon2id | — | — | **N/A** | No accounts, no passwords. Argon2id is PQ-adequate and reserved in policy if passwords appear. |
| JWT | — | — | **N/A** | None. |
| Cookies / sessions / CSRF tokens | — | — | **N/A** | App sets no cookies (`worker.js` strips them). |
| Webhooks (outbound signed) | — | — | **N/A** | Traps record hits; no signed webhook delivery. |
| RSA / ECDSA / ECDH / Ed25519 in app code | — | — | **N/A** | No application-owned asymmetric signatures or key exchange. Binance Ed25519/RSA API keys are rejected by the UI. |
| Asymmetric crypto in dependencies | PyNaCl / libsodium | Library implements box/sign; **Szlaban does not call them** | **N/A** for this app | Used APIs: AEAD, and via ctypes HMAC-SHA512 + `crypto_kdf`. |

## 3. Weak / legacy algorithms

| Algorithm | Action | Justification |
|---|---|---|
| MD5 | **Kept, justified** | RE report shows MD5 so a user can paste it into public scanners. Not used for authentication, integrity of secrets, or storage. Canonical id is SHA-256. Removing it would change the EN/PL/ZH UI. |
| SHA-1 | **Kept, justified** | Same as MD5: display / VirusTotal-style correlation only. |
| SHA-256 of trap keys | **Removed for new writes** | Replaced by HMAC-SHA512. Legacy 64-hex values still verify, then rehash on successful view. |
| `random` (Mersenne Twister) | **Not used for secrets** | Only tarpit sleep. Tokens, keys, nonces use `secrets` / `os.urandom`. |
| JWT / weak JWT keys | **N/A** | No JWT. |
| HMAC-SHA256 (Binance) | **Kept** | External protocol mandate. Symmetric; PQ-adequate. |
| Cookies / CSRF | **N/A** | No cookies. |

## 4. Crypto agility

Every stored ciphertext carries `h = v1:xc20p:k<kid>`. Every stored MAC carries `v1:hs512:k<kid>:<hex>`. Decrypt and verify dispatch on that header. An unknown version or algorithm id fails closed. A later primitive gets a new id in `crypto_policy.py` without changing the header shape.

XChaCha20-Poly1305 with a 256-bit key, HMAC-SHA512, and Argon2id are already PQ-adequate. They stay.

## 5. Asymmetric signatures and key exchange (hybrid ML-DSA / SLH-DSA plan)

Szlaban has **no** application-owned asymmetric signatures and **no** application-owned key exchange. TLS is terminated by Cloudflare, Render, Binance and public RPC providers. A hybrid ML-DSA / SLH-DSA rollout does not start in this codebase; it starts with those platforms. If Szlaban later signs its own artifacts, add a signature registry next to `AEAD_ALGS` and prefer hybrid Ed25519+ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).

## 6. Library versions for future FIPS 203 / 204 / 205

| Component | Version in this project | FIPS 203 ML-KEM | FIPS 204 ML-DSA | FIPS 205 SLH-DSA |
|---|---|---|---|---|
| libsodium | 1.0.18 (Debian/Ubuntu `libsodium23`; Docker image) | No | No | No |
| PyNaCl | 1.5–1.6 (`requirements.txt`) | No | No | No |
| Python hashlib / hmac | stdlib | No | No | No |
| OpenSSL (platform TLS) | whatever Render/Cloudflare ship | Needs a build with ML-KEM (OpenSSL 3.5+) | Needs ML-DSA | Needs SLH-DSA |

When a supported library lands, bump `requirements.txt` / the Docker base, add the new algorithm id to `crypto_policy.py`, and keep the `vN:alg:kID` header. Do not scatter algorithm names through feature modules.

## 7. Policy module

All algorithm ids, KDF contexts, Argon2id enablement, and the Binance HMAC mandate are defined in `crypto_policy.py`. Feature code calls `szcrypto` and does not pick primitives itself.
