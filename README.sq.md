# Implementimi dhe Krahasimi Praktik i AES-CBC dhe AES-GCM

**AES-CBC vs AES-GCM: practical implementation and comparison**

[English](README.md) | Shqip

[![CI](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/ci.yml/badge.svg)](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/ci.yml)
[![Benchmark](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/benchmark.yml/badge.svg)](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/benchmark.yml)
[![Security](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/security.yml/badge.svg)](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/security.yml)
[![Pages](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/pages.yml/badge.svg)](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/workflows/pages.yml)
[![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13%20%7C%203.14-3776AB)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Ky repozitor është pjesa praktike e një projekti universitar për lëndën Kriptografi në UBT. Ai
implementon AES-CBC, AES-CBC + HMAC-SHA256 (Encrypt-then-MAC) dhe AES-GCM mbi bibliotekën
[pyca/cryptography](https://cryptography.io/), i rindërton mënyrat CBC dhe GCM nga e para për
qëllime mësimore, i sulmon konstruksionet e dobëta me demonstrime të riprodhueshme dhe i mat të
gjitha në GitHub Actions. Çdo numër më poshtë vjen nga një ekzekutim i CI-së i lidhur në tekst.
Numrat janë lënë në formatin anglez (presje për mijëshet, pikë për dhjetoret), njësoj si në
skedarët e rezultateve.

**Faqja në internet:** <https://eriksalihu.github.io/aes-cbc-vs-gcm/> (në anglisht dhe shqip). Ajo
i paraqet me grafikë rezultatet e ruajtura në repozitor dhe ekzekuton në shfletuesin tuaj, me
WebCrypto, versionet JavaScript të katër demonstrimeve të sigurisë dhe të mënyrave të shkruara nga
e para. CI-ja i kontrollon këto versione me të njëjtët vektorë zyrtarë testimi dhe me enkriptime të
prodhuara nga kjo paketë.

## Shkurtimisht

Matja e performancës e 8 dhjetorit 2026 në një runner të GitHub-it (AMD EPYC 9V45, Python
3.13.18, cryptography 51.0.1), mediana e 7 mostrave. Krahas saj raportohet edhe një ekzekutim i
dytë në një AMD EPYC 7763.

- **GCM enkripton 10.6× më shpejt se CBC** për mesazhe 1 MiB: 14,816.5 kundrejt 1,398.5 MiB/s
  (AES-128). Në EPYC 7763 faktori ishte 3.2× (3,279.4 kundrejt 1,012.1 MiB/s): drejtimi mbetet
  i njëjtë, por madhësia e diferencës varet shumë nga procesori.
- **Dekriptimi CBC është 9.9× më i shpejtë se enkriptimi CBC** (13,783.5 kundrejt
  1,398.5 MiB/s në 1 MiB), sepse vetëm dekriptimi mund t'i përpunojë blloqet paralelisht.
- **AES-CBC + HMAC-SHA256 është varianti më i ngadaltë në të 72 rastet e matura**, në të dy
  ekzekutimet. Në 1 MiB ai enkripton me 58% të shpejtësisë së CBC-së së thjeshtë (813.9
  kundrejt 1,398.5 MiB/s), sepse SHA-256 bën një kalim të dytë mbi të dhënat.
- **Te mesazhet e vogla dominon kostoja fikse e çdo thirrjeje.** Enkriptimi i 64 bajtëve zgjat
  0.65 µs me GCM, 3.81 µs me CBC dhe 5.60 µs me CBC-HMAC, dhe në këtë madhësi AES-128 dhe
  AES-256 ndryshojnë më pak se 4%. Gjashtëmbëdhjetë herë më shumë të dhëna (1 KiB) e rrisin
  kohën vetëm me 20–26%.
- **Siguria:** sulmi me orakull të mbushjes rikuperoi një sekret 57-bajtësh nga AES-CBC me
  8,875 pyetje drejtuar orakullit (138.7 për bajt) dhe pa çelës. AES-CBC-HMAC dhe AES-GCM
  refuzuan çdo hyrje të manipuluar në të katër demonstrimet.

## Përmbajtja

1. [Sfondi teorik](#sfondi-teorik)
2. [Krahasimi](#krahasimi)
3. [Struktura e repozitorit](#struktura-e-repozitorit)
4. [Fillimi i shpejtë](#fillimi-i-shpejtë)
5. [Vendimet e projektimit](#vendimet-e-projektimit)
6. [Metodologjia](#metodologjia)
7. [Rezultatet](#rezultatet)
8. [Demonstrimet e sigurisë](#demonstrimet-e-sigurisë)
9. [Përfundime dhe rekomandime](#përfundime-dhe-rekomandime)
10. [Kufizimet dhe puna e ardhshme](#kufizimet-dhe-puna-e-ardhshme)
11. [Referencat](#referencat)
12. [Autori](#autori)

## Sfondi teorik

### AES shkurtimisht

AES [1] është një shifër me blloqe: ai e shndërron një bllok 128-bitësh në një tjetër nën një
çelës 128-, 192- ose 256-bitësh, me 10, 12 ose 14 raunde. Vetë AES-i enkripton (shifron)
saktësisht një bllok. Një **mënyrë operimi e shifrës me blloqe** përcakton si enkriptohen
mesazhet më të gjata, dhe pikërisht mënyra vendos shumicën e vetive të sigurisë. Procesorët
modernë x86 i ekzekutojnë raundet e AES-it në harduer (AES-NI), prandaj zakonisht edhe
shpejtësinë e vendos mënyra, jo shifra.

### CBC: Cipher Block Chaining

CBC [2] e kombinon me XOR çdo bllok të tekstit të hapur me bllokun e mëparshëm të tekstit të
shifruar, para se ta enkriptojë. Blloku i parë përdor një vektor inicializimi (IV) të
rastësishëm dhe të paparashikueshëm, ndërsa mesazhi plotësohet me mbushje (padding) deri në një
shumëfish të 16 bajtëve (PKCS#7).

```mermaid
flowchart LR
    IV["IV (16 bajtë, i rastësishëm)"] --> X1(("XOR"))
    P1["P1"] --> X1 --> E1["Enkriptim AES (K)"] --> C1["C1"]
    C1 --> X2(("XOR"))
    P2["P2"] --> X2 --> E2["Enkriptim AES (K)"] --> C2["C2"]
    C2 --> X3(("XOR"))
    P3["P3 + mbushje"] --> X3 --> E3["Enkriptim AES (K)"] --> C3["C3"]
```

- Enkriptimi është sekuencial: C<sub>i</sub> = E<sub>K</sub>(P<sub>i</sub> ⊕ C<sub>i−1</sub>)
  ka nevojë për bllokun e mëparshëm të shifruar.
- Dekriptimi (deshifrimi) paralelizohet: P<sub>i</sub> = D<sub>K</sub>(C<sub>i</sub>) ⊕
  C<sub>i−1</sub> përdor vetëm tekstin e shifruar, i cili dihet i tëri që në fillim.
- CBC ofron vetëm konfidencialitet. Asgjë nuk e zbulon një tekst të shifruar të modifikuar.

### GCM: Galois/Counter Mode

GCM [3, 4] enkripton me mënyrën numërues (CTR) dhe autentikon me GHASH, një polinom që
vlerësohet në GF(2<sup>128</sup>) në pikën sekrete H = E<sub>K</sub>(0<sup>128</sup>). Etiketa e
autentikimit mbulon të dhënat shoqëruese dhe tekstin e shifruar.

```mermaid
flowchart LR
    N["Nonce 96-bitësh + numërues"] --> KS["Rrjedha e çelësit AES-CTR"]
    P["Teksti i hapur P"] --> X(("XOR"))
    KS --> X --> C["Teksti i shifruar C"]
    A["Të dhënat shoqëruese A"] --> GH["GHASH me çelësin H mbi A, C dhe gjatësitë e tyre"]
    C --> GH
    GH --> XT(("XOR"))
    J0["E_K(J0), blloku i parë i numëruesit"] --> XT --> T["Etiketa T (16 bajtë)"]
```

- Edhe enkriptimi, edhe dekriptimi paralelizohen, dhe nuk nevojitet mbushje.
- Nonce-i 96-bitësh (numër që përdoret vetëm një herë) **nuk duhet të përsëritet kurrë** nën të
  njëjtin çelës (shih [demonstrimin 3](#3-ripërdorimi-i-nonce-it-në-aes-gcm)).

### AEAD

Enkriptimi i autentikuar me të dhëna shoqëruese (AEAD, RFC 5116 [5]) mbron konfidencialitetin e
tekstit të hapur, si dhe integritetin dhe autenticitetin e tekstit të hapur dhe të disa të
dhënave shoqëruese të pashifruara, p.sh. një header. Dekriptimi ose kthen saktësisht tekstin
origjinal, ose dështon. GCM është mënyrë AEAD që nga projektimi. CBC bëhet e tillë vetëm kur
kombinohet me një MAC sipas renditjes Encrypt-then-MAC, përbërja e përgjithshme që Bellare dhe
Namprempre e vërtetuan si të sigurt [10].

## Krahasimi

| Vetia | AES-CBC (PKCS#7) | AES-CBC + HMAC-SHA256 (Encrypt-then-MAC) | AES-GCM |
|---|---|---|---|
| Konfidencialiteti | Po, me IV të rastësishëm | Po | Po |
| Integriteti dhe autenticiteti | **Jo**, teksti i shifruar mund të manipulohet | Po, etiketë autentikimi HMAC 256-bitëshe | Po, etiketë autentikimi GHASH 128-bitëshe |
| Të dhëna shoqëruese (AAD) | Nuk mbështeten | Po, me gjatësinë si parashtesë brenda MAC-ut | Po, në mënyrë native |
| Mbushja (padding) | PKCS#7, 1–16 bajtë | PKCS#7, 1–16 bajtë | Asnjë |
| Enkriptim paralel | Jo, zinxhirim sekuencial | Jo, plus një kalim sekuencial HMAC | Po |
| Dekriptim paralel | Po | Po për AES-in, por kalimi HMAC është sekuencial | Po |
| Rregulli për IV / nonce | 16 bajtë, i paparashikueshëm (i rastësishëm) | 16 bajtë, i paparashikueshëm (i rastësishëm) | 12 bajtë, unik për çdo çelës; me nonce të rastësishëm: jo më shumë se 2<sup>32</sup> mesazhe për çelës [3] |
| Ripërdorimi i IV-së / nonce-it | Zbulon nëse mesazhet kanë blloqe fillestare identike | Njësoj si CBC | Ripërdorim i rrjedhës së çelësit (C1 ⊕ C2 = P1 ⊕ P2) dhe rikuperim i çelësit të GHASH, që lejon falsifikime [11, 12] |
| Shtesa për çdo mesazh | IV 16 bajtë + 1–16 bajtë mbushje | IV 16 bajtë + 1–16 bajtë mbushje + etiketë 32 bajtë | Nonce 12 bajtë + etiketë 16 bajtë |
| Përshpejtimi në harduer | AES-NI | AES-NI dhe zgjerimet SHA | AES-NI dhe shumëzimi pa bartje (PCLMULQDQ, VPCLMULQDQ) |
| Statusi në praktikë | E hequr nga TLS 1.3, i cili lejon vetëm suita AEAD [7] | Variant i standardizuar në JOSE: AES_CBC_HMAC_SHA2 [6] | Suitë AEAD në TLS 1.3 [7] |
| Sulme të njohura | Orakulli i mbushjes (Vaudenay 2002) [9], Lucky Thirteen 2013 [13], POODLE 2014 [14] | Lucky Thirteen goditi renditjen MAC-then-Encrypt në TLS; verifikimi i MAC-ut në fillim e eliminon orakullin e mbushjes | Ripërdorimi i nonce-it: Joux 2006 [11]; në vitin 2016 u gjetën 184 serverë HTTPS që përsërisnin nonce [12] |

## Struktura e repozitorit

```text
aes-cbc-vs-gcm/
├── src/aes_compare/
│   ├── __init__.py        protokolli Scheme, eksportet, all_schemes()
│   ├── __main__.py        CLI: python -m aes_compare {bench,plot,demo}
│   ├── cbc.py             AesCbc, AesCbcHmac (+ ndihmës me IV eksplicit për teste/demonstrime)
│   ├── gcm.py             AesGcm (+ ndihmës me nonce eksplicit për teste/demonstrime)
│   ├── benchmark.py       motori i matjeve -> CSV, JSON, Markdown
│   ├── plots.py           grafikë nga CSV-ja (matplotlib, Agg)
│   ├── educational/       CBC + PKCS#7 dhe GCM (GCTR + GHASH) të shkruara me dorë
│   └── demos/             ndryshimi i biteve, orakulli i mbushjes, ripërdorimi i nonce-it, matrica e ndërhyrjeve
├── tests/                 pytest: vektorë zyrtarë testimi, skemat, kodi edukativ, demonstrimet, matjet
├── results/               shkruhet vetëm nga workflow-i Benchmark
├── web/                   faqja për GitHub Pages: HTML, CSS dhe JavaScript, pa hap ndërtimi
└── .github/workflows/     ci.yml, benchmark.yml, security.yml, pages.yml
```

## Fillimi i shpejtë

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

Përdorimi i bibliotekës, me të dhëna shoqëruese:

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

## Vendimet e projektimit

- **Bibliotekë e verifikuar.** Tri skemat në `cbc.py` dhe `gcm.py` përdorin pyca/cryptography
  [15] (me OpenSSL në bazë). Kriptografi e shkruar me dorë ka vetëm në `educational/`, dhe aty
  shënohet qartë si e tillë.
- **IV ose nonce i ri i rastësishëm për çdo mesazh**, nga `os.urandom`. GCM përdor nonce
  96-bitësh, dhe docstring-u i tij e thotë kufirin prej 2<sup>32</sup> mesazhesh për çelës për
  nonce të rastësishëm (NIST SP 800-38D §8.3 [3]).
- **Encrypt-then-MAC me çelësa të veçantë.** `AesCbcHmac` nxjerr nga çelësi kryesor një çelës
  enkriptimi dhe një çelës MAC 32-bajtësh me HKDF-SHA256 dhe dy etiketa të ndryshme. Etiketa e
  autentikimit është HMAC-SHA256 mbi `len(aad) ‖ aad ‖ iv ‖ ciphertext`, ku parashtesa
  8-bajtëshe e gjatësisë e bën të qartë kufirin mes AAD-së dhe tekstit të shifruar. Varianti i
  standardizuar, AES_CBC_HMAC_SHA2 në RFC 7518 §5.2 [6], gjithashtu llogarit MAC-un mbi
  AAD ‖ IV ‖ tekstin e shifruar, por e ndan në dysh një çelës me gjatësi të dyfishtë në vend që
  të përdorë HKDF, e shton gjatësinë e AAD-së në bit në fund në vend që ta vendosë si
  parashtesë, dhe e shkurton etiketën (në 16 bajtë për AES_128_CBC_HMAC_SHA_256).
- **Verifiko para se të dekriptosh.** `AesCbcHmac.decrypt` kontrollon gjatësinë dhe etiketën
  para se ta prekë tekstin e shifruar, dhe çdo dështim ngre të njëjtin `InvalidTag`. Hyrja e
  manipuluar nuk arrin kurrë te kontrolli i mbushjes, prandaj nuk ka orakull të mbushjes (shih
  [demonstrimin 2](#2-sulmi-me-orakull-të-mbushjes)).
- **Krahasim në kohë konstante** i etiketave me `hmac.compare_digest`.
- **Asnjë AAD nuk injorohet në heshtje.** `AesCbc` i thjeshtë ngre `ValueError` kur i jepen
  të dhëna shoqëruese, në vend që t'i injorojë.
- **Kodi edukativ kontrollohet, nuk merret si i mirëqenë.** CBC dhe GCM të shkruara nga e para
  kalojnë çdo vektor zyrtar testimi dhe përputhen me bibliotekën në 128 hyrje të rastësishme
  secila.
- **Matje e paanshme e performancës.** Mbështjellësi i CBC-së e mbush vetëm bllokun e fundit
  dhe i bashkon IV-në, tekstin e shifruar dhe etiketën me një kopjim të vetëm, që krahasimi të
  matë mënyrat dhe jo kopjime të panevojshme në Python.
- **Analizë statike.** [Workflow-i Security](.github/workflows/security.yml) ekzekuton në çdo
  push grupet e rregullave `p/python` dhe `p/javascript` të Semgrep dhe pyetjet
  `security-extended` të CodeQL (për paketën dhe për JavaScript-in e faqes). Dy thirrjet CBC
  qëllimisht të paautentikuara në `cbc.py` janë shënuar në rresht me `# nosemgrep` dhe një
  arsye, dhe asnjë rregull nuk është çaktivizuar globalisht. CodeQL shënoi dy thirrjet ECB që
  përbëjnë primitivin AES për një bllok të vetëm në `educational/cbc_scratch.py`; të dy
  sinjalizimet u shqyrtuan dhe u mbyllën me arsyen "won't fix" për këtë shkak.

## Metodologjia

[Workflow-i Benchmark](.github/workflows/benchmark.yml) ekzekutohet vetëm kur niset manualisht
dhe e ruan rezultatin me commit në [`results/`](results/). Mjedisi i tij, sipas
[`results/environment.json`](results/environment.json):

| Elementi | Vlera |
|---|---|
| Data (UTC) | 2026-12-08T22:14:56+00:00 |
| Ekzekutimi i workflow-it | [48173908221](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/runs/48173908221), commit `40ff176` |
| Runner-i | `ubuntu-latest` i GitHub-it, Linux-7.0.0-1020-azure-x86_64-with-glibc2.43 |
| Procesori | AMD EPYC 9V45 96-Core Processor, 2 CPU logjike |
| Flamujt e CPU-së | aes, pclmulqdq, vaes, vpclmulqdq dhe sha_ni janë të gjithë të pranishëm |
| Python | 3.13.18 (CPython) |
| cryptography | 51.0.1, me OpenSSL 4.1.1 të përfshirë (1 Dec 2026) |
| OpenSSL i sistemit (përdoret nga `openssl speed`) | 3.5.5 (27 Jan 2026) |

Si prodhohen numrat (`src/aes_compare/benchmark.py`):

1. **Variantet:** AES-128 dhe AES-256 × {CBC, CBC-HMAC-SHA256, GCM} × {encrypt, decrypt} ×
   gjashtë madhësi nga 64 B deri në 16 MiB = 72 raste.
2. **Përgatitja jashtë kohëmatësit:** tekstet e hapura dhe të shifruara krijohen më parë, dhe
   çdo rast kontrollohet me `decrypt(encrypt(x)) == x`.
3. **Çfarë matet:** vetëm thirrjet `encrypt()` dhe `decrypt()`. IV-ja ose nonce-i i ri i
   rastësishëm që çdo thirrje `encrypt()` merr nga `os.urandom` është pjesë e kostos së matur,
   sepse kështu përdoret API-ja.
4. **Kohëmatësi:** `time.perf_counter_ns()`, me grumbulluesin e mbeturinave (garbage collector)
   të çaktivizuar gjatë matjes.
5. **Kalibrimi:** çdo rast e përsërit operacionin aq herë (1, 2, 5, 10, 20, …) sa që një mostër
   të zgjasë të paktën 0.1 s.
6. **Ndërthurja kundër zhurmës:** cikli i jashtëm kalon nëpër 8 raunde dhe cikli i brendshëm
   nëpër të 72 rastet në një renditje të rastësishme me farë (seed) të fiksuar. Raundi 0 është
   ngrohje dhe hidhet poshtë, kështu mbeten 7 mostra për rast.
7. **Metrikat për rast:** mediana në ns/operacion, gama ndërkuartilore (IQR), shpejtësia e
   përpunimit në MiB/s (madhësia ÷ mediana), operacione për sekondë dhe shtesa në bajtë.

**Dy ekzekutime, dy procesorë.** Runner-at e përbashkët të CI-së kanë zhurmë, prandaj
workflow-i u ekzekutua dy herë. Ekzekutimi i parë
([48172185462](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/runs/48172185462), i njëjti
softuer) mori një AMD EPYC 7763; i dyti, skedarët e të cilit janë në `results/`, një AMD EPYC
9V45. Runner-at e GitHub-it nuk janë një makinë e vetme e fiksuar, prandaj numrat absolutë
krahasohen vetëm brenda të njëjtit ekzekutim. Tabelat e ekzekutimit të parë gjenden në
përmbledhjen e punës (job summary) dhe në artefaktin e ngarkuar të atij ekzekutimi.

## Rezultatet

Katër tabelat më poshtë janë kopjuar fjalë për fjalë nga
[`results/benchmark.md`](results/benchmark.md) (ekzekutimi 48173908221, AMD EPYC 9V45), prandaj
titujt e kolonave mbeten në anglisht.

**Shpejtësia e përpunimit për mesazhe të mëdha (MiB/s, më e lartë është më mirë)**

| Variant | Encrypt 1 MiB | Decrypt 1 MiB | Encrypt 16 MiB | Decrypt 16 MiB |
|:---|---:|---:|---:|---:|
| AES-128-CBC | 1,398.5 | 13,783.5 | 1,285.6 | 8,892.1 |
| AES-128-CBC-HMAC-SHA256 | 813.9 | 1,697.6 | 782.3 | 1,532.4 |
| AES-128-GCM | 14,816.5 | 20,646.1 | 11,505.3 | 17,766.4 |
| AES-256-CBC | 1,043.1 | 12,376.4 | 988.3 | 8,780.5 |
| AES-256-CBC-HMAC-SHA256 | 673.8 | 1,671.0 | 647.4 | 1,537.7 |
| AES-256-GCM | 13,637.2 | 18,216.5 | 10,678.6 | 15,910.5 |

**Vonesa për mesazhe të vogla (µs për operacion, mediana me IQR, më e ulët është më mirë)**

| Variant | Encrypt 64 B | Decrypt 64 B | Encrypt 1 KiB | Decrypt 1 KiB |
|:---|---:|---:|---:|---:|
| AES-128-CBC | 3.81 (IQR 0.06) | 3.54 (IQR 0.05) | 4.63 (IQR 0.11) | 3.83 (IQR 0.04) |
| AES-128-CBC-HMAC-SHA256 | 5.60 (IQR 0.26) | 5.34 (IQR 0.05) | 6.73 (IQR 0.33) | 6.18 (IQR 0.15) |
| AES-128-GCM | 0.65 (IQR 0.01) | 0.85 (IQR 0.02) | 0.81 (IQR 0.01) | 0.99 (IQR 0.02) |
| AES-256-CBC | 3.87 (IQR 0.01) | 3.55 (IQR 0.08) | 4.89 (IQR 0.10) | 3.88 (IQR 0.15) |
| AES-256-CBC-HMAC-SHA256 | 5.48 (IQR 0.09) | 5.33 (IQR 0.13) | 7.15 (IQR 0.85) | 6.20 (IQR 0.16) |
| AES-256-GCM | 0.63 (IQR 0.00) | 0.85 (IQR 0.02) | 0.82 (IQR 0.04) | 1.02 (IQR 0.06) |

**Shtesa për çdo mesazh (bajtë që i shtohen tekstit të hapur)**

| Mode | 64 B | 1 KiB | 16 KiB | 256 KiB | 1 MiB | 16 MiB |
|:---|---:|---:|---:|---:|---:|---:|
| CBC | 32 | 32 | 32 | 32 | 32 | 32 |
| CBC-HMAC-SHA256 | 64 | 64 | 64 | 64 | 64 | 64 |
| GCM | 28 | 28 | 28 | 28 | 28 | 28 |

**Të gjitha rezultatet: shpejtësia mediane e përpunimit (MiB/s)**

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

![Shpejtësia e enkriptimit sipas madhësisë së mesazhit](results/throughput_encrypt.png)

![Shpejtësia e dekriptimit sipas madhësisë së mesazhit](results/throughput_decrypt.png)

![Shtesa për çdo mesazh](results/overhead.png)

**Baza native.** [`results/openssl_speed.txt`](results/openssl_speed.txt), e shkruar nga i
njëjti ekzekutim i workflow-it (vetëm enkriptim, pa Python):

```text
openssl speed, 16 KiB buffers, numbers in 1000s of bytes/s (native C, no Python overhead)
OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)
AES-128-CBC    1596358.66k
AES-256-CBC    1151205.38k
AES-128-GCM   21366882.30k
AES-256-GCM   18790318.08k
```

**Dy ekzekutimet krah për krah** (mediana nga `benchmark.md` e secilit ekzekutim):

| Metrika | Ekzekutimi 1: AMD EPYC 7763 | Ekzekutimi 2: AMD EPYC 9V45 |
|---|---:|---:|
| AES-128-GCM enkriptim, 1 MiB | 3,279.4 MiB/s | 14,816.5 MiB/s |
| AES-128-CBC enkriptim, 1 MiB | 1,012.1 MiB/s | 1,398.5 MiB/s |
| AES-128-CBC dekriptim, 1 MiB | 5,151.1 MiB/s | 13,783.5 MiB/s |
| AES-128-CBC-HMAC-SHA256 enkriptim, 1 MiB | 588.2 MiB/s | 813.9 MiB/s |
| AES-128-GCM enkriptim, 64 B | 1.08 µs | 0.65 µs |
| AES-128-CBC enkriptim, 64 B | 7.44 µs | 3.81 µs |

### Hipotezat

**H1. Për mesazhe të mëdha, GCM enkripton më shpejt se CBC.** E konfirmuar në të dy procesorët.
Në 1 MiB, enkriptimi GCM është 10.6× (AES-128) dhe 13.1× (AES-256) më i shpejtë se enkriptimi
CBC në EPYC 9V45, dhe 3.2× e 4.2× në EPYC 7763; në 16 MiB faktorët janë 8.9× / 10.8× dhe
3.0× / 3.7×. Arsyeja e drejtimit është strukturore: mënyra CTR i enkripton blloqet në mënyrë të
pavarur, ndërsa enkriptimi CBC duhet të presë çdo bllok të mëparshëm. Madhësia e diferencës nuk
është strukturore: kontrolli ynë i flamujve tregon VAES dhe VPCLMULQDQ në të dy procesorët,
prandaj nuk e shpjegon dot diferencën 4.5× në shpejtësinë e GCM-së mes tyre, dhe nuk e hetuam
se cilën rrugë kodi përdori OpenSSL. Edhe dekriptimi varet nga procesori: në EPYC 7763,
dekriptimi CBC e kaloi dekriptimin GCM në 1 MiB (5,151.1 kundrejt 3,697.5 MiB/s), ndërsa në
EPYC 9V45 GCM ishte 1.5× më i shpejtë (20,646.1 kundrejt 13,783.5 MiB/s).

**H2. Dekriptimi CBC është më i shpejtë se enkriptimi CBC.** E konfirmuar. Në 1 MiB, dekriptimi
është 9.9× (AES-128) dhe 11.9× (AES-256) më i shpejtë në EPYC 9V45, dhe 5.1× e 5.5× në EPYC
7763. Gjatë dekriptimit çdo bllok hyrës dihet që në fillim, prandaj njësia AES mund të punojë
njëkohësisht me disa blloqe; enkriptimi nuk mund ta nisë një bllok para se të mbarojë i
mëparshmi.

**H3. CBC-HMAC është varianti më i ngadaltë.** E konfirmuar në të 72 rastet e të dy
ekzekutimeve. Në 1 MiB ai enkripton me 58% të shpejtësisë së CBC-së së thjeshtë (813.9 kundrejt
1,398.5 MiB/s). Për dekriptimin kostoja relative është shumë më e madhe, 12% e CBC-së së
thjeshtë (1,697.6 kundrejt 13,783.5 MiB/s): dekriptimi CBC është i shpejtë dhe paralel, ndërsa
kalimi HMAC-SHA256 është sekuencial.

**H4. AES-256 është më i ngadaltë se AES-128.** E konfirmuar për mesazhe të mëdha dhe e
padukshme për të voglat. Për enkriptimin CBC në 1 MiB, AES-256 arrin 0.746× të shpejtësisë së
AES-128 në EPYC 9V45 dhe 0.731× në EPYC 7763, afër raportit të raundeve 10/14 ≈ 0.714. Për GCM
penaliteti është më i vogël (0.920× dhe 0.943×). Në 64 B raporti është mes 0.984 dhe 1.033 në
ekzekutimin 2, kështu që në disa qeliza me mesazhe të vogla AES-256 doli *pak më i shpejtë* se
AES-128 (deri në 3.3%, enkriptimi GCM në 64 B). Kjo duket si anomali, ndaj e ekzekutuam
workflow-in edhe një herë: në ekzekutimin tjetër e njëjta qelizë doli në drejtimin e kundërt
(0.989). Prandaj diferencat prej pak përqindësh në 64 B i trajtojmë si zhurmë dhe nuk
përpiqemi t'i shpjegojmë.

**H5. Për mesazhe shumë të vogla dominon kostoja fikse e thirrjes.** E konfirmuar. Kalimi nga
64 B në 1 KiB (16× më shumë të dhëna) e rrit kohën për thirrje vetëm me 21.5% (CBC), 25.9%
(GCM) dhe 20.1% (CBC-HMAC) në EPYC 9V45. Kostoja fikse ndryshon sipas API-së: një objekt
`AesGcm` mban një kontekst të vetëm `AESGCM` dhe çdo thirrje është një operacion i vetëm
(0.65 µs në 64 B), ndërsa çdo mesazh CBC ndërton një kontekst të ri `Cipher`, sepse IV-ja
fiksohet kur krijohet konteksti, plus një objekt për mbushjen (3.81 µs). CBC-HMAC ndërton edhe
një objekt HMAC (5.60 µs).

**H6. Shpejtësia në nivelin Python është shumë më e ulët se `openssl speed` native.** E
konfirmuar pjesërisht. Me mesazhe 16 KiB mbështjellësit Python arrijnë 70% (AES-128-CBC), 77%
(AES-256-CBC), 49% (AES-128-GCM) dhe 52% (AES-256-GCM) të `openssl speed` në EPYC 9V45, dhe
60–73% në EPYC 7763. Diferenca është më e madhe aty ku kodi native është më i shpejtë:
AES-128-GCM native kërkon rreth 0.8 µs për 16 KiB, kështu që një kosto fikse për thirrje e të
njëjtit rend e përgjysmon shpejtësinë. Dy numrat vijnë nga ndërtime të ndryshme të OpenSSL
(3.5.5 për `openssl speed`, 4.1.1 brenda cryptography), prandaj raportet janë të përafërta.

**U vu re gjithashtu:** në të dy ekzekutimet çdo variant është më i ngadaltë në 16 MiB se në
256 KiB ose 1 MiB (p.sh. enkriptimi AES-128-GCM bie nga 17,507.6 në 11,505.3 MiB/s në EPYC
9V45). Shkakun nuk e matëm.

## Demonstrimet e sigurisë

Të katër demonstrimet sulmojnë vetëm funksione të këtij repozitori, pa qasje në rrjet. Ato
ekzekutohen në çdo build të CI-së (`python -m aes_compare demo all`); rezultati më poshtë është
shkurtuar nga puna Python 3.13 e ekzekutimit të CI-së
[48170936705](https://github.com/eriksalihu/aes-cbc-vs-gcm/actions/runs/48170936705). Çelësat
janë të rastësishëm në çdo ekzekutim, prandaj numri i pyetjeve dhe bajtët e dëmtuar ndryshojnë
nga një ekzekutim në tjetrin. Rezultati i programeve mbetet në anglisht.

### 1. Sulmi i ndryshimit të biteve

**Çfarë tregon:** CBC mund të manipulohet. Pa çelës, sulmuesi bën XOR `student ⊕ admin__` në
bajtët 5–11 të IV-së dhe marrësi dekripton tekst të hapur të zgjedhur nga sulmuesi. Një bit i
ndryshuar në tekstin e shifruar e prish bllokun e vet dhe ndryshon të njëjtin bit në bllokun
pasardhës.

**Ekzekutimi:** `python -m aes_compare demo bit-flipping`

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

**Përfundimi:** enkriptimi pa autentikim nuk e ndalon modifikimin. Teksti i shifruar CTR i
GCM-së mund të manipulohet po aq në thelb, por etiketa e autentikimit e kap ndryshimin.

### 2. Sulmi me orakull të mbushjes

**Çfarë tregon:** sulmin e Vaudenay-t [9]. Një "server" dekripton AES-CBC dhe zbulon vetëm nëse
mbushja ishte e vlefshme. Ky bit i vetëm i mjafton sulmuesit për të dekriptuar gjithë
mesazhin, bllok pas blloku dhe duke filluar nga bajti i fundit, pa çelës.

**Ekzekutimi:** `python -m aes_compare demo padding-oracle`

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

**Përfundimi:** priten rreth 128 pyetje për bajt, dhe ky ekzekutim kërkoi 138.7. Verifikimi i
një MAC-u para se të preket mbushja e eliminon plotësisht orakullin.

### 3. Ripërdorimi i nonce-it në AES-GCM

**Çfarë tregon:** dy mesazhe të enkriptuara me të njëjtin çelës dhe nonce ndajnë të njëjtën
rrjedhë çelësi, prandaj C1 ⊕ C2 = P1 ⊕ P2. Njohja e njërit tekst të hapur zbulon tjetrin.
Demonstrimi shpjegon, pa e implementuar, se dy etiketa autentikimi nën të njëjtin nonce
zbulojnë edhe çelësin H të GHASH dhe lejojnë falsifikime (Joux [11]); Böck et al. gjetën
serverë realë HTTPS që përsërisnin nonce [12]. Për krahasim, një IV CBC i përsëritur tregon
vetëm nëse dy mesazhe fillojnë me blloqe identike.

**Ekzekutimi:** `python -m aes_compare demo nonce-reuse`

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

**Përfundimi:** ripërdorimi i nonce-it në GCM është katastrofik, ndërsa ripërdorimi i IV-së në
CBC zbulon shumë më pak. Shpejtësia e GCM-së vjen me një disiplinë të rreptë për nonce-in.

### 4. Matrica e ndërhyrjeve

**Çfarë tregon:** një bit i ndryshuar në secilin rajon të rezultatit të secilës skemë. Tabela
është rezultat i programit, prandaj mbetet në anglisht.

**Ekzekutimi:** `python -m aes_compare demo tamper-matrix`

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

**Përfundimi:** vetëm skemat e autentikuara e zbulojnë çdo modifikim, dhe e zbulojnë para
dekriptimit. Një gabim mbushjeje në CBC shfaqet rastësisht, jo sipas projektimit.

## Përfundime dhe rekomandime

- **Preferoni një AEAD:** AES-GCM, ose ChaCha20-Poly1305 aty ku mungon mbështetja në harduer për
  AES. Në të dy runner-at GCM ishte edhe enkriptimi më i shpejtë për çdo madhësi mesazhi, kështu
  që siguria dhe shpejtësia shkojnë në të njëjtin drejtim. (Për dekriptimin, CBC i thjeshtë
  ishte më i shpejtë në EPYC 7763 në 256 KiB dhe 1 MiB, por CBC i thjeshtë nuk ofron fare
  integritet.)
- **Nëse CBC është i pashmangshëm,** përdorni Encrypt-then-MAC me çelësa të veçantë, verifikoni
  MAC-un në kohë konstante para dekriptimit dhe ktheni një gabim të vetëm e të njëjtë për çdo
  dështim.
- **Mos e ripërdorni kurrë një nonce GCM nën të njëjtin çelës.** Përdorni nonce të rastësishëm
  96-bitësh për jo më shumë se 2<sup>32</sup> mesazhe për çelës, ose një numërues që nuk mund të
  përsëritet.
- **Merrni parasysh AES-GCM-SIV** (RFC 8452 [8]) kur nuk mund të garantohen nonce unikë; ai e
  kufizon dëmin e ripërdorimit të nonce-it.
- **Matni në makinën ku do të përdoret kodi:** raporti GCM/CBC ndryshoi nga 3.2× në 10.6× mes
  dy runner-ave të të njëjtit shërbim CI.

## Kufizimet dhe puna e ardhshme

**Kufizimet**

- Runner-at e përbashkët të CI-së kanë zhurmë, dhe dy ekzekutimet morën procesorë të ndryshëm;
  kuptim kanë vetëm krahasimet brenda të njëjtit ekzekutim.
- Matja e performancës mat një API Python, përfshirë koston për thirrje dhe kopjimet në
  memorie, jo vetë shifrën. Gjithçka ekzekutohet në një fije të vetme (single-threaded).
- Nuk ka analizë të kanaleve anësore (side channels). Kodi edukativ nuk punon në kohë konstante.
- Baza native përdor një ndërtim tjetër të OpenSSL nga ai që vjen me cryptography.

**Puna e ardhshme**

- Shtimi i ChaCha20-Poly1305 dhe AES-GCM-SIV në krahasim.
- Përsëritja e matjeve në runner-a ARM.
- Më shumë ekzekutime për çdo model procesori, për të matur ndryshueshmërinë mes ekzekutimeve.

## Referencat

1. NIST, FIPS 197 (përditësuar më 2023), *Advanced Encryption Standard (AES)*.
   <https://doi.org/10.6028/NIST.FIPS.197-upd1>
2. NIST, SP 800-38A (2001), *Recommendation for Block Cipher Modes of Operation: Methods and
   Techniques*. <https://doi.org/10.6028/NIST.SP.800-38A>
3. NIST, SP 800-38D (2007), *Recommendation for Block Cipher Modes of Operation:
   Galois/Counter Mode (GCM) and GMAC*. <https://doi.org/10.6028/NIST.SP.800-38D>
4. D. A. McGrew dhe J. Viega, *The Galois/Counter Mode of Operation (GCM)*, dorëzuar në NIST,
   2004. Vektorët e testimit për GCM në `tests/` vijnë nga Shtojca B e tij.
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
10. M. Bellare dhe C. Namprempre, *Authenticated Encryption: Relations among Notions and
    Analysis of the Generic Composition Paradigm*, ASIACRYPT 2000.
11. A. Joux, *Authentication Failures in NIST version of GCM*, koment drejtuar NIST-it, 2006.
    <https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/comments/800-38-series-drafts/gcm/joux_comments.pdf>
12. H. Böck, A. Zauner, S. Devlin, J. Somorovsky dhe P. Jovanovic, *Nonce-Disrespecting
    Adversaries: Practical Forgery Attacks on GCM in TLS*, USENIX WOOT 2016.
    <https://www.usenix.org/conference/woot16/workshop-program/presentation/bock>
13. N. J. AlFardan dhe K. G. Paterson, *Lucky Thirteen: Breaking the TLS and DTLS Record
    Protocols*, IEEE Symposium on Security and Privacy 2013.
14. B. Möller, T. Duong dhe K. Kotowicz, *This POODLE Bites: Exploiting the SSL 3.0 Fallback*,
    2014.
15. Dokumentacioni i pyca/cryptography. <https://cryptography.io/>

## Autori

**Erik Salihu**, student i BSc në Shkenca Kompjuterike dhe Inxhinieri (drejtimi Siguri
Kibernetike), UBT – University for Business and Technology.
[LinkedIn](https://www.linkedin.com/in/eriksaalihu/) ·
[Portfolio](https://eriksalihu.framer.website)

Pjesa praktike e projektit *Implementimi dhe Krahasimi Praktik i AES-CBC dhe AES-GCM*.

- **Lënda:** Kriptografi
- **Ligjëruese:** Prof.Asoc.Dr.sc. Elissa MOLLAKUQE (post. PhD në Kriptografi)

Publikuar me [licencën MIT](LICENSE).
