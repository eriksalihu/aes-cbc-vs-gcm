# AES-CBC vs AES-GCM: practical implementation and comparison

**Implementimi dhe Krahasimi Praktik i AES-CBC dhe AES-GCM**

English | [Shqip](README.sq.md)

[![CI](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/ci.yml/badge.svg)](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/ci.yml)
[![Benchmark](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/benchmark.yml/badge.svg)](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/benchmark.yml)
[![Security](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/security.yml/badge.svg)](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/security.yml)
[![Pages](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/pages.yml/badge.svg)](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/pages.yml)
[![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13%20%7C%203.14-3776AB)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

This repository is the practical part of a university project for the Cryptography course at
UBT. It implements AES-CBC, AES-CBC + HMAC-SHA256 (Encrypt-then-MAC) and AES-GCM on top of
[pyca/cryptography](https://cryptography.io/), rebuilds the CBC and GCM modes from scratch for
teaching, attacks the weak constructions with reproducible demos, and benchmarks all of them
in GitHub Actions. Every number below comes from a CI run linked in the text.

**Live site:** <https://eriksalihu.github.io/aes-cbc-vs-gcm/> (English and Albanian). It charts the
committed results and runs JavaScript ports of the four security demos and of the from-scratch
modes in your browser with WebCrypto. CI checks the ports against the same official test vectors
and against encryptions produced by this package.

## TL;DR

Benchmark of 8 December 2026 on a GitHub-hosted runner (AMD EPYC 9V45, Python 3.13.18,
cryptography 51.0.1), medians of 7 samples. A second run on an AMD EPYC 7763 is reported
alongside it.

- **GCM encrypts 10.6× faster than CBC** for 1 MiB messages: 14,816.5 vs 1,398.5 MiB/s
  (AES-128). On the EPYC 7763 the factor was 3.2× (3,279.4 vs 1,012.1 MiB/s): the direction
  holds, but the size of the gap depends heavily on the CPU.
- **CBC decryption is 9.9× faster than CBC encryption** (13,783.5 vs 1,398.5 MiB/s at 1 MiB),
  because only decryption can process blocks in parallel.
- **AES-CBC + HMAC-SHA256 is the slowest variant in all 72 measured cases**, in both runs. At
  1 MiB it encrypts at 58% of plain CBC's speed (813.9 vs 1,398.5 MiB/s), because SHA-256 makes
  a second pass over the data.
- **Per-call overhead dominates small messages.** Encrypting 64 bytes takes 0.65 µs with
  GCM, 3.81 µs with CBC and 5.60 µs with CBC-HMAC, and at that size AES-128 and AES-256 differ
  by less than 4%. Sixteen times more data (1 KiB) adds only 20–26% to the time.
- **Security:** a padding oracle recovered a 57-byte secret from AES-CBC with 8,875 oracle
  queries (138.7 per byte) and no key. AES-CBC-HMAC and AES-GCM rejected every tampered input
  in all four demos.

## Contents

1. [Background](#background)
2. [Comparison](#comparison)
3. [Repository structure](#repository-structure)
4. [Quick start](#quick-start)
5. [Design decisions](#design-decisions)
6. [Methodology](#methodology)
7. [Results](#results)
8. [Security demos](#security-demos)
9. [Conclusions and recommendations](#conclusions-and-recommendations)
10. [Limitations and future work](#limitations-and-future-work)
11. [References](#references)
12. [Author](#author)

## Background

### AES in brief

AES [1] is a block cipher: it maps one 128-bit block to another under a 128-, 192- or 256-bit
key, using 10, 12 or 14 rounds. On its own it encrypts exactly one block. A **mode of
operation** defines how longer messages are encrypted, and the mode decides most of the
security properties. Modern x86 CPUs run AES rounds in hardware (AES-NI), so the mode, not the
cipher, usually decides the speed as well.

### CBC: Cipher Block Chaining

CBC [2] XORs each plaintext block with the previous ciphertext block before encrypting it. The
first block uses a random, unpredictable IV, and the message is padded to a multiple of 16 bytes
(PKCS#7).

```mermaid
flowchart LR
    IV["IV (16 bytes, random)"] --> X1(("XOR"))
    P1["P1"] --> X1 --> E1["AES encrypt (K)"] --> C1["C1"]
    C1 --> X2(("XOR"))
    P2["P2"] --> X2 --> E2["AES encrypt (K)"] --> C2["C2"]
    C2 --> X3(("XOR"))
    P3["P3 + padding"] --> X3 --> E3["AES encrypt (K)"] --> C3["C3"]
```

- Encryption is sequential: C<sub>i</sub> = E<sub>K</sub>(P<sub>i</sub> ⊕ C<sub>i−1</sub>)
  needs the previous ciphertext block.
- Decryption parallelises: P<sub>i</sub> = D<sub>K</sub>(C<sub>i</sub>) ⊕ C<sub>i−1</sub> uses
  only ciphertext, which is all known in advance.
- CBC provides confidentiality only. Nothing detects a modified ciphertext.

### GCM: Galois/Counter Mode

GCM [3, 4] encrypts with counter (CTR) mode and authenticates with GHASH, a polynomial
evaluated in GF(2<sup>128</sup>) at the secret point H = E<sub>K</sub>(0<sup>128</sup>). The tag
covers the associated data and the ciphertext.

```mermaid
flowchart LR
    N["96-bit nonce + counter"] --> KS["AES-CTR keystream"]
    P["Plaintext P"] --> X(("XOR"))
    KS --> X --> C["Ciphertext C"]
    A["Associated data A"] --> GH["GHASH with key H over A, C and their lengths"]
    C --> GH
    GH --> XT(("XOR"))
    J0["E_K(J0), the first counter block"] --> XT --> T["Tag T (16 bytes)"]
```

- Encryption and decryption both parallelise, and no padding is needed.
- The 96-bit nonce must **never** repeat under the same key (see
  [demo 3](#3-nonce-reuse-in-aes-gcm)).

### AEAD

Authenticated encryption with associated data (AEAD, RFC 5116 [5]) protects the plaintext's
confidentiality and the integrity and authenticity of both the plaintext and some unencrypted
associated data, such as a header. Decryption either returns exactly the original plaintext or
fails. GCM is an AEAD mode by design. CBC becomes one only when it is combined with a MAC in the
Encrypt-then-MAC order, the generic composition that Bellare and Namprempre proved secure [10].

## Comparison

| Property | AES-CBC (PKCS#7) | AES-CBC + HMAC-SHA256 (Encrypt-then-MAC) | AES-GCM |
|---|---|---|---|
| Confidentiality | Yes, with a random IV | Yes | Yes |
| Integrity and authenticity | **No**, ciphertext is malleable | Yes, 256-bit HMAC tag | Yes, 128-bit GHASH tag |
| Associated data (AAD) | Not supported | Yes, length-prefixed inside the MAC | Yes, native |
| Padding | PKCS#7, 1–16 bytes | PKCS#7, 1–16 bytes | None |
| Parallel encryption | No, sequential chaining | No, plus a sequential HMAC pass | Yes |
| Parallel decryption | Yes | Yes for AES, but the HMAC pass is sequential | Yes |
| IV / nonce rule | 16 bytes, unpredictable (random) | 16 bytes, unpredictable (random) | 12 bytes, unique per key; random nonces: at most 2<sup>32</sup> messages per key [3] |
| IV / nonce reuse | Reveals whether messages share identical leading blocks | Same as CBC | Keystream reuse (C1 ⊕ C2 = P1 ⊕ P2) and GHASH key recovery, which enables forgeries [11, 12] |
| Overhead per message | 16-byte IV + 1–16 bytes of padding | 16-byte IV + 1–16 bytes of padding + 32-byte tag | 12-byte nonce + 16-byte tag |
| Hardware acceleration | AES-NI | AES-NI and SHA extensions | AES-NI and carry-less multiply (PCLMULQDQ, VPCLMULQDQ) |
| Real-world status | Removed from TLS 1.3, which allows only AEAD cipher suites [7] | Standardised relative in JOSE: AES_CBC_HMAC_SHA2 [6] | AEAD cipher suite in TLS 1.3 [7] |
| Notable attacks | Padding oracle (Vaudenay 2002) [9], Lucky Thirteen 2013 [13], POODLE 2014 [14] | Lucky Thirteen targeted the MAC-then-Encrypt order in TLS; verifying the MAC first removes the padding oracle | Nonce reuse: Joux 2006 [11]; 184 HTTPS servers found repeating nonces in 2016 [12] |

## Repository structure

```text
aes-cbc-vs-gcm/
├── src/aes_compare/
│   ├── __init__.py        Scheme protocol, exports, all_schemes()
│   ├── __main__.py        CLI: python -m aes_compare {bench,plot,demo}
│   ├── cbc.py             AesCbc, AesCbcHmac (+ explicit-IV helpers for tests/demos)
│   ├── gcm.py             AesGcm (+ explicit-nonce helper for tests/demos)
│   ├── benchmark.py       measurement engine -> CSV, JSON, Markdown
│   ├── plots.py           charts from the CSV (matplotlib, Agg)
│   ├── educational/       CBC + PKCS#7 and GCM (GCTR + GHASH) written by hand
│   └── demos/             bit flipping, padding oracle, nonce reuse, tamper matrix
├── tests/                 pytest: official vectors, schemes, educational code, demos, benchmark
├── results/               written only by the Benchmark workflow
├── web/                   the GitHub Pages site: HTML, CSS and JavaScript, no build step
└── .github/workflows/     ci.yml, benchmark.yml, security.yml, pages.yml
```

## Quick start

```bash
git clone https://github.com/eriksalihu/aes-cbc-vs-gcm.git
cd aes-cbc-vs-gcm
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest                                    # official vectors, behaviour, demos, benchmark
python -m aes_compare demo all            # the four security demos
python -m aes_compare bench --sizes 64,1024,1048576 --repeats 3 --out my-results
python -m aes_compare plot --csv my-results/benchmark.csv --out my-results
```

Using the library, with associated data:

```python
import os

from aes_compare import AesGcm

key = os.urandom(32)                             # AES-256 key: keep it secret
scheme = AesGcm(key)
header = b"student=1042"                         # authenticated, not encrypted
blob = scheme.encrypt(b"grade: A", aad=header)   # nonce || ciphertext || tag
assert scheme.decrypt(blob, aad=header) == b"grade: A"
# A different header, or any changed byte in blob, raises cryptography.exceptions.InvalidTag.
```

## Design decisions

- **Vetted library.** The three schemes in `cbc.py` and `gcm.py` use pyca/cryptography [15]
  (OpenSSL underneath). Hand-written cryptography exists only in `educational/` and is marked
  as such.
- **A fresh random IV or nonce for every message**, from `os.urandom`. GCM uses 96-bit nonces,
  and its docstring states the limit of 2<sup>32</sup> messages per key for random nonces
  (NIST SP 800-38D §8.3 [3]).
- **Encrypt-then-MAC with separate keys.** `AesCbcHmac` derives an encryption key and a 32-byte
  MAC key from the master key with HKDF-SHA256 and two distinct labels. The tag is
  HMAC-SHA256 over `len(aad) ‖ aad ‖ iv ‖ ciphertext`, where the 8-byte length prefix keeps the
  boundary between the AAD and the ciphertext unambiguous. The standardised relative,
  AES_CBC_HMAC_SHA2 in RFC 7518 §5.2 [6], also MACs AAD ‖ IV ‖ ciphertext, but it splits a
  double-length key instead of using HKDF, appends the AAD length in bits instead of prefixing
  it, and truncates the tag (to 16 bytes for AES_128_CBC_HMAC_SHA_256).
- **Verify before decrypting.** `AesCbcHmac.decrypt` checks the length and the tag before it
  touches the ciphertext, and every failure raises the same `InvalidTag`. Tampered input never
  reaches the padding check, so there is no padding oracle (see [demo 2](#2-padding-oracle-attack)).
- **Constant-time comparison** of tags with `hmac.compare_digest`.
- **No silent AAD.** Plain `AesCbc` raises `ValueError` when it is given associated data instead
  of ignoring it.
- **Educational code is checked, not trusted.** The from-scratch CBC and GCM pass every
  official test vector and agree with the library on 128 random inputs each.
- **A fair benchmark.** The CBC wrapper pads only the final block and joins IV, ciphertext and
  tag in a single copy, so the comparison measures the modes rather than avoidable Python copies.
- **Static analysis.** The [Security workflow](.github/workflows/security.yml) runs Semgrep's
  `p/python` and `p/javascript` rulesets and CodeQL's `security-extended` queries (for the
  package and for the site's JavaScript) on every push. The two intentionally unauthenticated
  CBC calls in `cbc.py` are annotated inline with `# nosemgrep` and a reason, and no rule is
  disabled globally. CodeQL flagged the two ECB calls that form the single-block AES primitive
  in `educational/cbc_scratch.py`; both alerts were reviewed and dismissed as "won't fix" with
  that reason.

## Methodology

The [Benchmark workflow](.github/workflows/benchmark.yml) runs only when started by hand and
commits its output to [`results/`](results/). Its environment, from
[`results/environment.json`](results/environment.json):

| Item | Value |
|---|---|
| Date (UTC) | 2026-12-08T22:14:56+00:00 |
| Workflow run | [48173908221](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/runs/48173908221), commit `40ff176` |
| Runner | GitHub-hosted `ubuntu-latest`, Linux-7.0.0-1020-azure-x86_64-with-glibc2.43 |
| CPU | AMD EPYC 9V45 96-Core Processor, 2 logical CPUs |
| CPU flags | aes, pclmulqdq, vaes, vpclmulqdq and sha_ni all present |
| Python | 3.13.18 (CPython) |
| cryptography | 51.0.1, with its bundled OpenSSL 4.1.1 (1 Dec 2026) |
| System OpenSSL (used by `openssl speed`) | 3.5.5 (27 Jan 2026) |

How the numbers are produced (`src/aes_compare/benchmark.py`):

1. **Variants:** AES-128 and AES-256 × {CBC, CBC-HMAC-SHA256, GCM} × {encrypt, decrypt} × six
   sizes from 64 B to 16 MiB = 72 cases.
2. **Setup outside the timer:** plaintexts and ciphertexts are created first, and every case is
   checked with `decrypt(encrypt(x)) == x`.
3. **What is timed:** only the `encrypt()` and `decrypt()` calls. The fresh random IV or nonce
   that every `encrypt()` call draws from `os.urandom` is part of the measured cost, because
   that is how the API is used.
4. **Timer:** `time.perf_counter_ns()`, with the garbage collector disabled while timing.
5. **Calibration:** each case repeats its operation enough times (1, 2, 5, 10, 20, …) for one
   sample to last at least 0.1 s.
6. **Interleaving against noise:** the outer loop runs over 8 rounds and the inner loop over all
   72 cases in a seeded random order. Round 0 is a warm-up and is discarded, which leaves 7
   samples per case.
7. **Metrics per case:** median ns/op, interquartile range (IQR), throughput in MiB/s
   (size ÷ median), operations per second and overhead in bytes.

**Two runs, two CPUs.** Shared CI runners are noisy, so the workflow was run twice. The first
run ([48172185462](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/runs/48172185462), same
software) was assigned an AMD EPYC 7763; the second, whose files are in `results/`, an AMD EPYC
9V45. GitHub-hosted runners are not one fixed machine, so absolute numbers are only comparable
within a run. The first run's tables are in that run's job summary and in its uploaded artifact.

## Results

The four tables below are copied verbatim from
[`results/benchmark.md`](results/benchmark.md) (run 48173908221, AMD EPYC 9V45).

**Large-message throughput (MiB/s, higher is better)**

| Variant | Encrypt 1 MiB | Decrypt 1 MiB | Encrypt 16 MiB | Decrypt 16 MiB |
|:---|---:|---:|---:|---:|
| AES-128-CBC | 1,398.5 | 13,783.5 | 1,285.6 | 8,892.1 |
| AES-128-CBC-HMAC-SHA256 | 813.9 | 1,697.6 | 782.3 | 1,532.4 |
| AES-128-GCM | 14,816.5 | 20,646.1 | 11,505.3 | 17,766.4 |
| AES-256-CBC | 1,043.1 | 12,376.4 | 988.3 | 8,780.5 |
| AES-256-CBC-HMAC-SHA256 | 673.8 | 1,671.0 | 647.4 | 1,537.7 |
| AES-256-GCM | 13,637.2 | 18,216.5 | 10,678.6 | 15,910.5 |

**Small-message latency (µs per operation, median with IQR, lower is better)**

| Variant | Encrypt 64 B | Decrypt 64 B | Encrypt 1 KiB | Decrypt 1 KiB |
|:---|---:|---:|---:|---:|
| AES-128-CBC | 3.81 (IQR 0.06) | 3.54 (IQR 0.05) | 4.63 (IQR 0.11) | 3.83 (IQR 0.04) |
| AES-128-CBC-HMAC-SHA256 | 5.60 (IQR 0.26) | 5.34 (IQR 0.05) | 6.73 (IQR 0.33) | 6.18 (IQR 0.15) |
| AES-128-GCM | 0.65 (IQR 0.01) | 0.85 (IQR 0.02) | 0.81 (IQR 0.01) | 0.99 (IQR 0.02) |
| AES-256-CBC | 3.87 (IQR 0.01) | 3.55 (IQR 0.08) | 4.89 (IQR 0.10) | 3.88 (IQR 0.15) |
| AES-256-CBC-HMAC-SHA256 | 5.48 (IQR 0.09) | 5.33 (IQR 0.13) | 7.15 (IQR 0.85) | 6.20 (IQR 0.16) |
| AES-256-GCM | 0.63 (IQR 0.00) | 0.85 (IQR 0.02) | 0.82 (IQR 0.04) | 1.02 (IQR 0.06) |

**Per-message overhead (bytes added to the plaintext)**

| Mode | 64 B | 1 KiB | 16 KiB | 256 KiB | 1 MiB | 16 MiB |
|:---|---:|---:|---:|---:|---:|---:|
| CBC | 32 | 32 | 32 | 32 | 32 | 32 |
| CBC-HMAC-SHA256 | 64 | 64 | 64 | 64 | 64 | 64 |
| GCM | 28 | 28 | 28 | 28 | 28 | 28 |

**All results: median throughput (MiB/s)**

| Variant | Operation | 64 B | 1 KiB | 16 KiB | 256 KiB | 1 MiB | 16 MiB |
|:---|:---|---:|---:|---:|---:|---:|---:|
| AES-128-CBC | encrypt | 16.0 | 211.0 | 1,064.4 | 1,424.1 | 1,398.5 | 1,285.6 |
| AES-128-CBC | decrypt | 17.3 | 255.2 | 3,526.5 | 15,286.1 | 13,783.5 | 8,892.1 |
| AES-128-CBC-HMAC-SHA256 | encrypt | 10.9 | 145.2 | 639.6 | 821.8 | 813.9 | 782.3 |
| AES-128-CBC-HMAC-SHA256 | decrypt | 11.4 | 158.0 | 1,083.9 | 1,690.1 | 1,697.6 | 1,532.4 |
| AES-128-GCM | encrypt | 94.4 | 1,199.8 | 10,075.5 | 17,507.6 | 14,816.5 | 11,505.3 |
| AES-128-GCM | decrypt | 71.6 | 983.8 | 9,408.2 | 20,731.2 | 20,646.1 | 17,766.4 |
| AES-256-CBC | encrypt | 15.8 | 199.9 | 843.2 | 1,040.4 | 1,043.1 | 988.3 |
| AES-256-CBC | decrypt | 17.2 | 251.9 | 3,376.5 | 13,314.3 | 12,376.4 | 8,780.5 |
| AES-256-CBC-HMAC-SHA256 | encrypt | 11.1 | 136.5 | 552.6 | 674.5 | 673.8 | 647.4 |
| AES-256-CBC-HMAC-SHA256 | decrypt | 11.5 | 157.6 | 1,084.1 | 1,670.4 | 1,671.0 | 1,537.7 |
| AES-256-GCM | encrypt | 97.6 | 1,183.7 | 9,384.6 | 15,582.1 | 13,637.2 | 10,678.6 |
| AES-256-GCM | decrypt | 71.9 | 961.1 | 8,862.5 | 18,359.3 | 18,216.5 | 15,910.5 |

![Encryption throughput by message size](results/throughput_encrypt.png)

![Decryption throughput by message size](results/throughput_decrypt.png)

![Per-message overhead](results/overhead.png)

**Native baseline.** [`results/openssl_speed.txt`](results/openssl_speed.txt), written by the
same workflow run (encryption only, no Python involved):

```text
openssl speed, 16 KiB buffers, numbers in 1000s of bytes/s (native C, no Python overhead)
OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)
AES-128-CBC    1596358.66k
AES-256-CBC    1151205.38k
AES-128-GCM   21366882.30k
AES-256-GCM   18790318.08k
```

**The two runs side by side** (medians from each run's `benchmark.md`):

| Metric | Run 1: AMD EPYC 7763 | Run 2: AMD EPYC 9V45 |
|---|---:|---:|
| AES-128-GCM encrypt, 1 MiB | 3,279.4 MiB/s | 14,816.5 MiB/s |
| AES-128-CBC encrypt, 1 MiB | 1,012.1 MiB/s | 1,398.5 MiB/s |
| AES-128-CBC decrypt, 1 MiB | 5,151.1 MiB/s | 13,783.5 MiB/s |
| AES-128-CBC-HMAC-SHA256 encrypt, 1 MiB | 588.2 MiB/s | 813.9 MiB/s |
| AES-128-GCM encrypt, 64 B | 1.08 µs | 0.65 µs |
| AES-128-CBC encrypt, 64 B | 7.44 µs | 3.81 µs |

### Hypotheses

**H1. For large messages, GCM encrypts faster than CBC.** Confirmed on both CPUs. At 1 MiB, GCM
encryption is 10.6× (AES-128) and 13.1× (AES-256) faster than CBC encryption on the EPYC 9V45,
and 3.2× and 4.2× on the EPYC 7763; at 16 MiB the factors are 8.9× / 10.8× and 3.0× / 3.7×. The
reason for the direction is structural: CTR mode encrypts blocks independently, while CBC
encryption must wait for each previous block. The size of the gap is not structural: our flag
check shows VAES and VPCLMULQDQ on both CPUs, so it cannot explain the 4.5× difference in GCM
throughput between them, and we did not investigate which code path OpenSSL used. Decryption
depends on the CPU too: on the EPYC 7763, CBC decryption beat GCM decryption at 1 MiB
(5,151.1 vs 3,697.5 MiB/s), while on the EPYC 9V45 GCM was 1.5× faster (20,646.1 vs
13,783.5 MiB/s).

**H2. CBC decryption is faster than CBC encryption.** Confirmed. At 1 MiB, decryption is 9.9×
(AES-128) and 11.9× (AES-256) faster on the EPYC 9V45, and 5.1× and 5.5× on the EPYC 7763. In
decryption every input block is known in advance, so the AES unit can work on several blocks at
once; encryption cannot start a block before the previous one is finished.

**H3. CBC-HMAC is the slowest variant.** Confirmed in all 72 cases of both runs. At 1 MiB it
encrypts at 58% of plain CBC's speed (813.9 vs 1,398.5 MiB/s). For decryption the relative cost
is far larger, 12% of plain CBC (1,697.6 vs 13,783.5 MiB/s): CBC decryption is fast and
parallel, while the HMAC-SHA256 pass is sequential.

**H4. AES-256 is slower than AES-128.** Confirmed for large messages and invisible for small
ones. For CBC encryption at 1 MiB, AES-256 reaches 0.746× of AES-128's throughput on the EPYC
9V45 and 0.731× on the EPYC 7763, close to the round ratio 10/14 ≈ 0.714. For GCM the penalty is
smaller (0.920× and 0.943×). At 64 B the ratio lies between 0.984 and 1.033 in run 2, so in a
few small-message cells AES-256 measured *slightly faster* than AES-128 (by up to 3.3%, GCM
encryption at 64 B). That looks anomalous, so we ran the workflow a second time: in the other
run the same cell went the other way (0.989). We therefore treat differences of a few percent at
64 B as noise and do not try to explain them.

**H5. For tiny messages, per-call overhead dominates.** Confirmed. Going from 64 B to 1 KiB
(16× the data) adds only 21.5% (CBC), 25.9% (GCM) and 20.1% (CBC-HMAC) to the time per call on
the EPYC 9V45. The fixed cost differs by API: an `AesGcm` object holds one `AESGCM` context and
each call is a single operation (0.65 µs at 64 B), while every CBC message builds a new
`Cipher` context, because the IV is fixed when the context is created, plus a padder
(3.81 µs). CBC-HMAC also builds an HMAC object (5.60 µs).

**H6. Python-level throughput is far below native `openssl speed`.** Partly confirmed. With
16 KiB messages the Python wrappers reach 70% (AES-128-CBC), 77% (AES-256-CBC), 49%
(AES-128-GCM) and 52% (AES-256-GCM) of `openssl speed` on the EPYC 9V45, and 60–73% on the
EPYC 7763. The gap is largest where the native code is fastest: native AES-128-GCM needs about
0.8 µs for 16 KiB, so a fixed per-call cost of the same order halves the throughput. The two
numbers come from different OpenSSL builds (3.5.5 for `openssl speed`, 4.1.1 inside
cryptography), so the ratios are approximate.

**Also observed:** in both runs every variant is slower at 16 MiB than at 256 KiB or 1 MiB
(for example, AES-128-GCM encryption drops from 17,507.6 to 11,505.3 MiB/s on the EPYC 9V45).
We did not measure the cause.

## Security demos

All four demos attack only functions in this repository, with no network access. They run in
every CI build (`python -m aes_compare demo all`); the output below is trimmed from the
Python 3.13 job of CI run
[48170936705](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/runs/48170936705). Keys are
random in every run, so query counts and garbled bytes change from run to run.

### 1. Bit flipping

**What it shows:** CBC is malleable. Without the key, an attacker XORs `student ⊕ admin__` into
IV bytes 5–11 and the receiver decrypts attacker-chosen plaintext. One flipped ciphertext bit
garbles its own block and flips the same bit in the next block.

**Run:** `python -m aes_compare demo bit-flipping`

```text
Plaintext            : b'role=student;uid=1042;course=crypto'
Attacker XORs        : b'student' ^ b'admin__' into IV bytes 5-11 (no key needed)
AES-CBC decrypts to  : b'role=admin__;uid=1042;course=crypto'  <- no error

One bit flipped in ciphertext block 1 (byte 1, mask 0x01):
  plaintext block 1  : 56/128 bits changed (garbled: 5af6158910767e7a7776e0667225b4a3)
  plaintext block 2  : b'=1042;course=cry' -> b'=0042;course=cry'

AES-CBC-HMAC-SHA256  : InvalidTag - tampering detected, nothing decrypted
AES-GCM              : InvalidTag - tampering detected, nothing decrypted
```

**Takeaway:** encryption without authentication does not stop modification. GCM's CTR
ciphertext is just as malleable underneath, but its tag catches the change.

### 2. Padding oracle attack

**What it shows:** the attack of Vaudenay [9]. A "server" decrypts AES-CBC and reveals only
whether the padding was valid. That single bit lets the attacker decrypt the whole message,
block by block and last byte first, without the key.

**Run:** `python -m aes_compare demo padding-oracle`

```text
Server  : decrypts AES-CBC and reveals only "padding valid?" (True/False)
Target  : IV + 4 ciphertext blocks; the attacker never uses the key
  block 1: b'student=1042;gra'  (2,145 queries)
  block 2: b'de=A+;note=paddi'  (2,436 queries)
  block 3: b'ng oracles leak '  (1,542 queries)
  block 4: b'plaintext\x07\x07\x07\x07\x07\x07\x07'  (2,752 queries)
Recovered plaintext: b'student=1042;grade=A+;note=padding oracles leak plaintext'
Exact match: True | 8,875 queries (138.7 per byte) | 0.08 s

Signal test - one ciphertext byte set to its 255 other values; inputs accepted:
  AES-256-CBC               :   1  (leaks padding validity)
  AES-256-CBC-HMAC-SHA256   :   0  (no signal: MAC/tag checked first)
  AES-256-GCM               :   0  (no signal: MAC/tag checked first)

Same attack against AES-256-CBC-HMAC-SHA256: failed after 256 queries, 0 bytes recovered
```

**Takeaway:** about 128 queries per byte are expected, and this run needed 138.7. Verifying a
MAC before touching the padding removes the oracle completely.

### 3. Nonce reuse in AES-GCM

**What it shows:** two messages encrypted with the same key and nonce share a keystream, so
C1 ⊕ C2 = P1 ⊕ P2. Knowing one plaintext reveals the other. The demo explains, without
implementing it, that two tags under one nonce also leak the GHASH key H and allow forgeries
(Joux [11]); Böck et al. found real HTTPS servers repeating nonces [12]. For contrast, a
repeated CBC IV only shows whether two messages start with identical blocks.

**Run:** `python -m aes_compare demo nonce-reuse`

```text
P1 (known to the attacker): b'Lecture 7 slides: GCM nonces must never repeat.'
P2 (secret)               : <unknown to the attacker>
C1 XOR C2 == P1 XOR P2    : True
P2 = (C1 XOR C2) XOR P1   : b'exam=crypto;room=B-204;password=blue-folder-777'
Recovered without the key : True

Contrast - AES-CBC with a repeated IV (3-block messages):
  b'role=student;uid=1042;course=crypto' vs b'role=student;uid=7777;course=crypto'
    -> identical leading ciphertext blocks: 1 of 3
  b'role=student;uid=1042;course=crypto' vs b'role=teacher;uid=1042;course=crypto'
    -> identical leading ciphertext blocks: 0 of 3
```

**Takeaway:** nonce reuse in GCM is catastrophic, while IV reuse in CBC leaks much less. GCM's
speed comes with a strict nonce discipline.

### 4. Tamper matrix

**What it shows:** one flipped bit in each region of each scheme's output.

**Run:** `python -m aes_compare demo tamper-matrix`

| Bit flipped in | AES-256-CBC | AES-256-CBC-HMAC-SHA256 | AES-256-GCM |
|---|---|---|---|
| IV / nonce | accepted, corrupted plaintext | detected | detected |
| first ciphertext byte | accepted, corrupted plaintext | detected | detected |
| last ciphertext byte | padding error | detected | detected |
| tag | n/a | detected | detected |

```text
A padding error is not integrity protection. Flipping a bit of the last CBC
ciphertext byte garbles the whole last block, and that random block still
passed the padding check in 20 of 4096 trials (0.49%; expected about 1/255 = 0.39%).
```

**Takeaway:** only the authenticated schemes detect every modification, and they detect it
before decrypting. A CBC padding error appears by chance, not by design.

## Conclusions and recommendations

- **Prefer an AEAD:** AES-GCM, or ChaCha20-Poly1305 where AES hardware is missing. On both
  runners GCM was also the fastest encryption at every message size, so security and speed
  point the same way. (For decryption, plain CBC was faster on the EPYC 7763 at 256 KiB and
  1 MiB, but plain CBC offers no integrity at all.)
- **If CBC is unavoidable,** use Encrypt-then-MAC with separate keys, verify the MAC in constant
  time before decrypting, and return one uniform error for every failure.
- **Never reuse a GCM nonce under one key.** Use random 96-bit nonces for at most 2<sup>32</sup>
  messages per key, or a counter that cannot repeat.
- **Consider AES-GCM-SIV** (RFC 8452 [8]) when unique nonces cannot be guaranteed; it limits
  the damage of nonce reuse.
- **Measure on the target machine:** the GCM-to-CBC ratio changed from 3.2× to 10.6× between
  two runners of the same CI service.

## Limitations and future work

**Limitations**

- Shared CI runners are noisy, and the two runs were assigned different CPUs; only
  within-run comparisons are meaningful.
- The benchmark measures a Python API, including per-call overhead and memory copies, not the
  raw cipher. Everything runs single-threaded.
- There is no side-channel analysis. The educational code is not constant-time.
- The native baseline uses a different OpenSSL build than the one bundled with cryptography.

**Future work**

- Add ChaCha20-Poly1305 and AES-GCM-SIV to the comparison.
- Repeat the benchmark on ARM runners.
- Record more runs per CPU model to quantify run-to-run variation.

## References

1. NIST, FIPS 197 (updated 2023), *Advanced Encryption Standard (AES)*.
   <https://doi.org/10.6028/NIST.FIPS.197-upd1>
2. NIST, SP 800-38A (2001), *Recommendation for Block Cipher Modes of Operation: Methods and
   Techniques*. <https://doi.org/10.6028/NIST.SP.800-38A>
3. NIST, SP 800-38D (2007), *Recommendation for Block Cipher Modes of Operation:
   Galois/Counter Mode (GCM) and GMAC*. <https://doi.org/10.6028/NIST.SP.800-38D>
4. D. A. McGrew and J. Viega, *The Galois/Counter Mode of Operation (GCM)*, submission to NIST,
   2004. The GCM test vectors used in `tests/` come from its Appendix B.
5. RFC 5116 (2008), *An Interface and Algorithms for Authenticated Encryption*.
   <https://www.rfc-editor.org/rfc/rfc5116>
6. RFC 7518 (2015), *JSON Web Algorithms (JWA)*, §5.2 AES_CBC_HMAC_SHA2.
   <https://www.rfc-editor.org/rfc/rfc7518#section-5.2>
7. RFC 8446 (2018), *The Transport Layer Security (TLS) Protocol Version 1.3*.
   <https://www.rfc-editor.org/rfc/rfc8446>
8. RFC 8452 (2019), *AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption*.
   <https://www.rfc-editor.org/rfc/rfc8452>
9. S. Vaudenay, *Security Flaws Induced by CBC Padding – Applications to SSL, IPSEC, WTLS…*,
   EUROCRYPT 2002.
10. M. Bellare and C. Namprempre, *Authenticated Encryption: Relations among Notions and
    Analysis of the Generic Composition Paradigm*, ASIACRYPT 2000.
11. A. Joux, *Authentication Failures in NIST version of GCM*, comment to NIST, 2006.
    <https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/comments/800-38-series-drafts/gcm/joux_comments.pdf>
12. H. Böck, A. Zauner, S. Devlin, J. Somorovsky and P. Jovanovic, *Nonce-Disrespecting
    Adversaries: Practical Forgery Attacks on GCM in TLS*, USENIX WOOT 2016.
    <https://www.usenix.org/conference/woot16/workshop-program/presentation/bock>
13. N. J. AlFardan and K. G. Paterson, *Lucky Thirteen: Breaking the TLS and DTLS Record
    Protocols*, IEEE Symposium on Security and Privacy 2013.
14. B. Möller, T. Duong and K. Kotowicz, *This POODLE Bites: Exploiting the SSL 3.0 Fallback*,
    2014.
15. pyca/cryptography documentation. <https://cryptography.io/>

## Author

**Erik Salihu**, BSc Computer Science and Engineering (Cyber Security), UBT – University for
Business and Technology.
[LinkedIn](https://www.linkedin.com/in/eriksaalihu/) ·
[Portfolio](https://eriksalihu.framer.website)

Practical part of the project *Implementimi dhe Krahasimi Praktik i AES-CBC dhe AES-GCM*.

- **Course:** Cryptography
- **Lecturer:** Prof.Asoc.Dr.sc. Elissa MOLLAKUQE (post. PhD in Cryptography)

Released under the [MIT License](LICENSE).
