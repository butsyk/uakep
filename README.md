# uakep: Ukrainian КЕП signatures in pure Python

## What this is

uakep is a pure-Python library for Ukrainian qualified electronic signatures (КЕП) on ДСТУ 4145-2002, ported from [jkurwa](https://github.com/dstucrypt/jkurwa). Its first job is to sign documents for the State Tax Service's fiscal server (ПРРО) in the exact format that server accepts, using the key files sellers already have.

No native binaries, no Java, no Node: the goal is `pip install` and sign.

**Українською.** uakep — бібліотека на чистому Python для кваліфікованого електронного підпису за ДСТУ 4145-2002, порт бібліотеки jkurwa. Вона читатиме ключі (Key-6.dat, .jks, .pfx) і підписуватиме документи у форматі CAdES з позначкою часу, як цього вимагає фіскальний сервер ДПС для програмних РРО.

## Status

Beta: the API may change before 1.0. uakep reads key files, signs with a time-stamp, and verifies the tax service's samples and ЦЗО's examples. Milestone 0.2 is reached: the live fiscal server accepts its signed commands, made with a real seller's key. Documents, which carry a time-stamp, are not yet proven there. The next step is a test shift signed with a real key, the gate of milestone 0.3 (see the [roadmap](https://github.com/butsyk/uakep/blob/main/ROADMAP.md)). Until then, `unwrap()` checks that an answer is signed, and with `trusted=` which CA issued the signer's certificate, but not that the signer is the fiscal server.

## Why it exists

Python has no open-source library that signs the way the fiscal server requires. The tax service publishes the protocol, XSD schemas and examples, but no client library in any language ([official description](https://tax.gov.ua/baneryi/programni-rro/opis-ari-fiskalnogo-servera/opis-ari--kontrolyuyuchogo-organu/), [Markdown mirror](https://github.com/VSydorenko/prro_docs)). Sending a document is a plain HTTP POST; signing it is the hard part.

| Library | Language | Source | Notes |
| --- | --- | --- | --- |
| [IIT signing library](https://iit.com.ua/downloads) | C, with a Python interface | Closed, native binary | Its downloads page publishes no license terms |
| [jkurwa](https://github.com/dstucrypt/jkurwa) | JavaScript | Open, BSD | Maintained since 2014; reads Key-6.dat, .jks and .pfx; adds signature time-stamps |
| [ppolib](https://github.com/leon-mbs/ppolib) | PHP | Open, MIT | Port of jkurwa, written for a CRM's ПРРО |
| [uacrypto](https://github.com/h0rn3t/uacrypto) | Go | Open | First published in November 2026 |

A Python service today needs a native binary or a second runtime beside it. uakep removes both.

## First release: scope and non-goals

The first release does what the fiscal server needs and nothing more. The server's rules are in its [API description](https://github.com/VSydorenko/prro_docs), section «Порядок засвідчення повідомлень».

- **Keys:** read the private key from IIT Key-6.dat, PrivatBank .jks and PKCS#12 .pfx files, given the password.
- **Signature:** sign and verify with ДСТУ 4145-2002 on binary-field curves, named or given in the certificate, with the ГОСТ 34.311-95 hash (ДСТУ 7564 «Купина» where a certificate needs it).
- **Container:** build CAdES-E-T signed data with the document attached and the signer's certificate inside, and without issuer certificates, CRLs or OCSP answers.
- **Time-stamp:** add a signature time-stamp (RFC 3161) from the server named in the signer's certificate for online documents, and none for offline ones; never a content time-stamp, which the fiscal server refuses.
- **Certificates:** read owner name, РНОКПП or ЄДРПОУ, validity and key usage.
- **Answers:** unwrap the fiscal server's signed answers and verify its signature.

Not in the first release: encryption (EnvelopedData), XAdES, PAdES and ASiC, cloud signatures such as Дія.Підпис, hardware tokens, certificate lookup over CMP, OCSP and CRL checks, and a ПРРО client (receipt XML, shifts, offline mode).

## API

A sketch of the intended use; names and arguments may change before 1.0.

```python
from uakep import load_key, sign, unwrap

# Key-6.dat holds no certificate, so pass the .cer file; .jks and .pfx carry their own
key = load_key("Key-6.dat", password="…", certificate="signer.cer")

# CAdES-E-T: document attached, signer's certificate inside, and a signature
# time-stamp from the server named in that certificate. uakep makes no network
# calls: your post(url, request) sends the request and returns the answer.
signed = sign(receipt_xml, key, timestamp=post)
# async code: signed = await sign_async(receipt_xml, key, timestamp=async_post)
# offline documents: sign(receipt_xml, key), without a time-stamp

# POST `signed` to https://fs.tax.gov.ua:8643/fs/doc as application/octet-stream
# trusted: the CA certificates (Certificate.load) whose signers you accept
ticket_xml = unwrap(response_body, trusted=[ca])  # checks the signature and its issuer
```

## Speed

uakep is pure Python. On an Apple-silicon Mac with Python 3.11, signing takes about 10 ms and verifying 15 ms, or 30 ms with a time-stamp.

Loading a key is the slow part: about 1 s for Key-6.dat and 3 s for a .pfx with two keys, because the password goes through 10 000 hash rounds written in Python. A .jks loads in 30 ms.

Load the key once and keep the `SigningKey`. In async code, call `load_key()` in a thread (`asyncio.to_thread`). `sign_async()` awaits only the time-stamp request; the signing itself runs inline.

## How correctness is proven

Every layer is checked against ground truth that uakep did not produce, from the curve arithmetic up to the live fiscal server.

| Check | What it proves | Ground truth |
| --- | --- | --- |
| Standard test vectors | Field and curve arithmetic, ДСТУ 4145 signatures, ГОСТ 34.311 and Купина hashes, ГОСТ 28147 match the standards | Worked examples in each standard |
| Official test data | Real certificates parse; real CAdES-BES, -T, -C and -X signatures verify; key files decrypt to the right keys | [ЦЗО test examples](https://czo.gov.ua/testexamples), CA certificates, key files with known passwords |
| The tax service's signed samples | A signed receipt, Z-report and command, as the fiscal server sees them, verify and unwrap | «Приклади з КЕП» published with the [API description](https://github.com/VSydorenko/prro_docs) |
| Fuzzing | Malformed key files, certificates and server answers raise clean errors, never crash or hang | Property-based and fuzz tests |
| Fiscal server, test mode | A whole shift (open, sale, Z-report, close) is accepted with a real key; test documents carry no tax effect | `<TESTING>true</TESTING>` documents on the live server |
| Real use | Keys from many CAs and real receipts, every day | Production users |

## Security and legal notes

- **Keys stay with the caller.** uakep never writes a key or password to disk or logs, and never sends either over the network.
- **Timing.** Python integers are not constant-time. uakep keeps jkurwa's countermeasure, a signing scalar of fixed bit length, and is meant for a server signing its own documents, not for hardware an attacker can measure.
- **Not a certified signature tool.** uakep has no expert conclusion from Держспецзв'язку. Nothing in the fiscal server's protocol names the software that made a signature, but whether your use needs certified software is a question for your lawyer.
- **Reporting a vulnerability.** Use GitHub's private vulnerability reporting on this repository, not a public issue.

## Credits, license and contributing

- **Credits.** The cryptography is ported from [jkurwa](https://github.com/dstucrypt/jkurwa) by Ilya Petrov. [ppolib](https://github.com/leon-mbs/ppolib) by leon-mbs is a second reference. The protocol notes come from the tax service's [published description](https://tax.gov.ua/baneryi/programni-rro/opis-ari-fiskalnogo-servera/opis-ari--kontrolyuyuchogo-organu/), mirrored as Markdown in [VSydorenko/prro_docs](https://github.com/VSydorenko/prro_docs).
- **License.** MIT for uakep's own code. Ported parts keep jkurwa's copyright notice and BSD terms, collected in NOTICE.
- **Contributing.** The most useful help is test data: a document signed with a key from a CA not yet covered, or one the fiscal server rejected, with its error. Never send a private key or its password. A signed document carries your certificate, so share only what you are fine making public. To see whether uakep reads your own key files, run `python -m uakep check key.jks signer.cer`: it works offline, and its output leaves out names and numbers, so it is safe to paste into an issue.
