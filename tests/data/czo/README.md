# ЦЗО test signatures

Official test examples of qualified electronic signatures, published by ЦЗО (Центральний засвідчувальний орган, the Central Certification Authority) on [czo.gov.ua/testexamples](https://czo.gov.ua/testexamples) («Тестові приклади кваліфікованого електронного підпису»).

- **Source:** each file from `https://czo.gov.ua/download/test_sign/CAdES/<path>`, the path given below.
- **Version:** the server's Last-Modified date of each file, below. ЦЗО also keeps a change log for the page at [czo.gov.ua/changes/testexamples](https://czo.gov.ua/changes/testexamples).
- **Fetched:** 2026-11-13.
- **Checksums:** `SHA256SUMS`; `tests/test_data.py` fails if a file changes.

`DSTU_*` files are signed with ДСТУ 4145-2002 and the ГОСТ 34.311 hash, `DSTU-7564_*` files with ДСТУ 4145-2002 and the Купина (ДСТУ 7564:2014) hash. Every signature is over `test.txt` (`Test\r\n`), attached except in `DSTU_CAdES-BES_detached.p7s`. The `*_sign.cer` and `*_encryption.cer` files are the certificates the page offers now. For ДСТУ 4145 with ГОСТ 34.311 the signing certificate is the one inside the examples. The ДСТУ 7564 certificates were replaced on 2026-04-24 by a new test owner, «TEST TEST Testov Test», valid until 2027-04-24, so they did not sign the 2024 examples; they are kept as a second, current certificate to parse. The CA that issued them is `CAO-CA-Test-2025.cer`, described [below](#test-root-and-ca-certificates).

The examples' signer is a test person, «ТЕСТ Тестовий Тест Тестович», with certificates valid from 2024-03-03 22:00 to 2026-03-03 21:59:59 UTC; tests must not assume they are still valid today.

| File | Path under `/download/test_sign/CAdES/` | Last-Modified |
| --- | --- | --- |
| `DSTU-7564_CAdES-BES.p7s` | `DSTU-7564/enveloped/CAdES-BES/test.txt.p7s` | 2024-03-04 |
| `DSTU-7564_CAdES-C.p7s` | `DSTU-7564/enveloped/CAdES-C/test.txt.p7s` | 2024-03-04 |
| `DSTU-7564_CAdES-T.p7s` | `DSTU-7564/enveloped/CAdES-T/test.txt.p7s` | 2024-03-04 |
| `DSTU-7564_CAdES-X_Long-Full.p7s` | `DSTU-7564/enveloped/CAdES-X_Long-Full/test.txt.p7s` | 2024-03-04 |
| `DSTU-7564_CAdES-X_Long.p7s` | `DSTU-7564/enveloped/CAdES-X_Long/test.txt.p7s` | 2024-03-04 |
| `DSTU-7564_encryption.cer` | `DSTU-7564/DSTU_encryption.cer` | 2026-04-24 |
| `DSTU-7564_sign.cer` | `DSTU-7564/DSTU_sign.cer` | 2026-04-24 |
| `DSTU_CAdES-BES.p7s` | `DSTU/enveloped/CAdES-BES/test.txt.p7s` | 2024-03-04 |
| `DSTU_CAdES-BES_detached.p7s` | `DSTU/detached/CAdES-BES/test.txt.p7s` | 2024-03-04 |
| `DSTU_CAdES-C.p7s` | `DSTU/enveloped/CAdES-C/test.txt.p7s` | 2024-03-04 |
| `DSTU_CAdES-T.p7s` | `DSTU/enveloped/CAdES-T/test.txt.p7s` | 2024-03-04 |
| `DSTU_CAdES-X_Long-Full.p7s` | `DSTU/enveloped/CAdES-X_Long-Full/test.txt.p7s` | 2024-03-04 |
| `DSTU_CAdES-X_Long.p7s` | `DSTU/enveloped/CAdES-X_Long/test.txt.p7s` | 2024-03-04 |
| `DSTU_encryption.cer` | `DSTU/DSTU_encryption.cer` | 2024-03-04 |
| `DSTU_sign.cer` | `DSTU/DSTU_sign.cer` | 2024-03-04 |
| `test.txt` | `DSTU/detached/CAdES-BES/test.txt` | 2024-03-04 |

## Test root and CA certificates

ЦЗО publishes the certificates of its test CA on [czo.gov.ua/testca-certificates](https://czo.gov.ua/testca-certificates) («Кореневі сертифікати відкритих тестових ключів»). The page links the sets of 2021 and 2024 file by file. The newest set, made on 2025-12-30, is only in the archive of all of them.

- **Source:** `https://czo.gov.ua/download/certificates_test/CA-FULL.zip`, 54 certificates. The two files below are members of it, unchanged.
- **Version:** the archive's Last-Modified date, 2025-12-31. Its SHA-256 was `0b202976c5a98f5b0761f4723e4d58718c5db0610d18fd1c90fbc897d18def23`.
- **Fetched:** 2026-12-19.

Both certificates are signed with ДСТУ 4145-2002 over the Купина hash, the root's by its own key. The CA issued the two `DSTU-7564_*.cer` certificates above, so the three make a whole chain signed over Купина. No example on the page is signed by a certificate of this chain.

| File | Owner | Valid | Time in the archive |
| --- | --- | --- | --- |
| `CAO-Test-2025.cer` | «Центральний засвідчувальний орган (ROOT TEST)», serial number `UA-43220851-2601`; a key on the 431-bit curve | 2025-12-30 to 2035-12-30 | 2025-12-30 13:28 |
| `CAO-CA-Test-2025.cer` | «Адміністратор ІТС ЦЗО (CA TEST)», serial number `UA-43395033-2601`; a key on the 257-bit curve | 2025-12-30 to 2030-12-30 | 2025-12-30 15:32 |
