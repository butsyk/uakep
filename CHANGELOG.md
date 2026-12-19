# Changelog

Notable changes to uakep, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-12-19

### Added

- A key file or certificate may name its curve by an OID under the Купина-384 or Купина-512 arc, `1.2.804.2.1.1.1.1.3.6.2.1.2` and `1.2.804.2.1.1.1.1.3.6.3.1.2`. The official OID table numbers the ten standard curves under four arcs; uakep knew two, ГОСТ 34.311 and Купина-256, and refused the other two as an unknown curve. This is about the curve's name only: a key or signature whose algorithm is ДСТУ 4145 with Купина-384 or Купина-512 is still refused, as no official sample exists to check one against.

## [0.2.0] - 2026-11-30

Milestone 0.2 is reached: the live fiscal server accepted signed commands made with a real seller's key. The code is the same as in 0.1.3.

### Changed

- uakep is Beta, no longer Alpha, in the README's Status and in the package's classifier. The API may still change before 1.0.
- Roadmap: the gate of milestone 0.2 is now what the live server proved, that it accepts signed commands made with a real key. A test shift, the old gate, is the gate of a new milestone 0.3, and «More key files» moves to 0.4. Documents, which carry a time-stamp, are not yet proven on the live server.

## [0.1.3] - 2026-11-28

### Added

- `verify()` and `unwrap()` take `trusted=`, the CA certificates whose signers you accept, and `trusted_tsa=`, the same for the time-stamping service. The signer's certificate, or the TSA's, must then be signed by one of them, valid at the time of signing. ЦЗО's root issues TSA certificates itself, so it belongs in `trusted_tsa=`, not in `trusted=`. CA certificates with keys other than ДСТУ 4145 are passed over. `check_timestamp()` takes `trusted=` for the TSA.
- `Certificate.subject_der`, the subject name exactly as encoded.
- `Verified.unchecked_timestamps` counts the signature time-stamps that could not be checked because their TSA's certificate is missing. A `timestamp` of `None` used to mean either no time-stamp or one that could not be checked.
- `verify()`, `unwrap()` and `check_timestamp()` take `tsa_certificates=`: a token that does not carry its TSA's certificate is checked with one from this list. ЦЗО's CAdES-T, -C and -X Long examples check out with the TSA certificate their X Long-Full examples carry. As in the CA lists, a certificate with a key other than ДСТУ 4145 is passed over, and a damaged one is a `CertificateError`.
- `python -m uakep check FILE...` checks, offline, that uakep reads your key files. It reads each key file and certificate, pairs the keys with the certificates, and has every signing pair sign and verify a test string. Its output leaves out names, РНОКПП, serial numbers and key material, so it is safe to paste into an issue.
- `UakepError`, one class to catch every error uakep raises for input it refuses. `SignatureError`, `CertificateError`, `KeyFileError`, `TimeStampError` and `UnsupportedError` derive from it. It is a `ValueError`, as each of them was.

### Changed

- `verify()` and `unwrap()` refuse a signer whose certificate does not allow signing, or was not valid when it signed: at the checked signature time-stamp, else at its signingTime attribute. Without either, its validity is not checked.
- A value that must be bytes is checked. `sign()`, `verify()`, `unwrap()`, `check_timestamp()`, `Certificate()` and `Certificate.load()` take bytes, a bytearray or a memoryview; anything else is a `TypeError` that names the argument. So is a `load_key()` password that is neither a `str` nor bytes, and a `timestamp` function's answer that is not bytes. `verify("text")` used to raise a `SignatureError`, and `load_key(file, None)` an `AttributeError`.
- `SigningKey()` raises `CertificateError` for a certificate issued for another key, and `sign()` raises it for a certificate without a subjectKeyIdentifier. Both used to raise a plain `ValueError`.
- `sign()` and `sign_async()` refuse a certificate that does not allow signing, with a `CertificateError`. `verify()` refuses such a signer, and `load_key()` such a certificate; a `SigningKey` built by hand used to sign with it all the same.
- `Certificate.is_valid_at()` says what it needs when the datetime has no time zone. It is still a `TypeError`; the message used to be Python's "can't compare offset-naive and offset-aware datetimes".
- A time written without a time zone is refused where it is read: validity dates in a certificate (`CertificateError`), a signingTime attribute (`SignatureError`), the time in a time-stamp token (`TimeStampError`). So is a signingTime or token time in the year 0. Such times used to surface later as Python's comparison error, or not at all: `is_valid_at()` failed with a `TypeError` on such a certificate, and `Verified.signing_time` could hold a datetime without a zone.

### Fixed

- `verify()` finds the signer's certificate when several fit one signer identifier, as when a certificate is issued again for the same key. It takes the one the signed signingCertificateV2 attribute names; it used to take the first, and fail when the attribute named another. Without the attribute it still takes the first. A certificate in the signed data whose key identifier cannot be read is passed over; standing before the signer's, it used to fail the check.
- `sign(5, key)` signed five zero bytes, because `bytes(5)` is five zero bytes. It is now a `TypeError`.
- `load_key()` no longer hangs on a key file that asks for a huge PBKDF2 iteration count. The count comes from the file: the files CAs issue ask for 10 000, about two seconds of work, and a crafted file could ask for days. More than 100 000 for one key, or 1 000 000 for the whole file, is now an `UnsupportedError`. A count below 1 is a `KeyFileError`; it used to be taken as 1.
- `load_key()` opens a PKCS#12 file whose encrypted safe was made with a non-ASCII password in Windows-1251. About 1 such file in 256 used to be refused with the right password: the UTF-8 form, tried first, decrypted to bytes that began like DER and was taken for right. A wrong password on such a file now raises `WrongPasswordError`; about 1 time in 256 it used to raise a plain `KeyFileError`. About 1 such file in 65 536 seemed to hold no certificate, because the wrong form decrypted to bytes that read as an empty safe; the right form is now tried there too.
- `load_key()` raises `KeyFileError` for a damaged encrypted PKCS#8 file, or a file whose outer structure is cut short. Such files used to raise a plain `ValueError` or `AttributeError`.

## [0.1.2] - 2026-11-21

### Added

- All ten standard curves of ДСТУ 4145-2002. A certificate or key file that names its curve by OID used to be refused unless the curve had 191, 257 or 431 bits; the curves of 163, 167, 173, 179, 233, 307 and 367 bits are now read too.

### Changed

- `load_key()` reads a PKCS#12 file or Java KeyStore that also holds keys of other algorithms, such as ECDSA or RSA: it passes over them. One such key used to make the whole file unreadable. A file with no ДСТУ 4145 key at all raises `UnsupportedError` and names the algorithms it found.

### Fixed

- A damaged certificate raises `CertificateError` from whichever field is read. A broken extension or public key used to surface from `key_usage`, `tsp_url`, `public_key` and other fields as a plain `ValueError` or a `UnicodeDecodeError`.
- `load_key()` passes over a damaged certificate inside a key file and uses the next one. It used to raise a plain `ValueError`.
- `Certificate.drfo` and `Certificate.edrpou` are `None` for a subject that gives the field twice; they used to raise `AttributeError`.

## [0.1.1] - 2026-11-14

### Fixed

- `verify()` no longer hangs on a certificate that spells out a curve over a made-up field. Such a certificate takes no key to make. A curve given by its parameters must now have a field degree from 163 to 509, an irreducible field polynomial, a coefficient `b` inside the field and an order that fits the curve.
- `verify()` and `unwrap()` raise `SignatureError` for signed data they cannot read, however it is damaged. An empty or mistyped attribute value used to escape as `IndexError` or a plain `ValueError`. A damaged time-stamp token is a `TimeStampError` in the same way.

## [0.1.0] - 2026-11-13

The first release.

### Added

- `load_key()` reads the private key from IIT Key-6.dat, PKCS#12 (.pfx), Java KeyStore (.jks) and PKCS#8 files, given the password, and pairs it with its signing certificate.
- `Certificate` reads the owner, РНОКПП, ЄДРПОУ, validity, key usage, the ДСТУ 4145 public key and the time-stamping service's URL.
- `sign()` builds CAdES signed data in the layout of the tax service's signed samples: data attached, the signer's certificate inside, a ГОСТ 34.311 or Купина-256 digest.
- Signature time-stamps (RFC 3161) from the service named in the signer's certificate: `sign(..., timestamp=post)` and `await sign_async(..., timestamp=post)`. uakep makes no network calls; `post` is the caller's.
- `verify()` and `unwrap()` check ДСТУ 4145 signatures, their signed attributes and their signature time-stamps.
- ДСТУ 4145-2002 on binary curves, the ГОСТ 34.311-95 and ДСТУ 7564 «Купина» hashes, and the ГОСТ 28147-89 cipher, in pure Python.

Not yet proven: a test shift accepted by the fiscal server with a real key, the gate of milestone 0.2.

[Unreleased]: https://github.com/butsyk/uakep/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/butsyk/uakep/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/butsyk/uakep/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/butsyk/uakep/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/butsyk/uakep/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/butsyk/uakep/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/butsyk/uakep/releases/tag/v0.1.0
