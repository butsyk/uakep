"""Check, offline, that uakep reads your key files.

    python -m uakep check key.jks
    python -m uakep check Key-6.dat signer.cer

A key file asks for its password, which is not shown. A file ending in .cer, .crt, .pem or
.der is read as a certificate. Every key is matched with every certificate found, across all
the files, and each matching pair signs a test string that is then verified. Nothing is
written to disk and nothing leaves this machine.

The output leaves out names, РНОКПП, serial numbers and key material, so it is safe to paste
into an issue.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from . import __version__, cades
from .asn1 import UakepError, UnsupportedError
from .certificate import Certificate, CertificateError
from .dstu4145 import PrivateKey
from .keystore import read_key_file

CERTIFICATE_SUFFIXES = {".cer", ".crt", ".pem", ".der"}
TEST_STRING = b"uakep key check"


def _kind(exc: Exception) -> str:
    """The name of the error's public class; uakep's own subclasses of it are not for showing."""
    return next(c.__name__ for c in type(exc).__mro__ if not c.__name__.startswith("_"))


def _family(digest_algorithm: str) -> str:
    return "Купина-256" if digest_algorithm == cades.KUPYNA_256 else "ГОСТ 34.311"


def _describe(cert: Certificate, label: str) -> None:
    """Print what kind of certificate this is, without its owner's name or numbers."""
    try:
        try:
            key = f"{cert.public_key.curve.m}-bit curve"
        except UnsupportedError as exc:
            key = str(exc)
        # A self-signed certificate names its owner as its issuer.
        own = cert.issuer_der == cert.subject_der
        issuer = "self-signed" if own else f"CA {cert.issuer.get('common_name', '?')!r}"
        usage = "signing" if cert.can_sign else ", ".join(sorted(cert.key_usage)) or "no key usage"
        family = _family(cades._digest_for(cert)[0])
        lines = [
            f"  {label}: {issuer}; {usage}; {family}; {key}",
            f"    valid {cert.not_before.isoformat()[:10]} to {cert.not_after.isoformat()[:10]};"
            f" РНОКПП present: {cert.drfo is not None}; ЄДРПОУ present: {cert.edrpou is not None};"
            f" TSA {cert.tsp_url}",
        ]
    except CertificateError as exc:
        lines = [f"  {label}: damaged: {exc}"]
    print(*lines, sep="\n")


def check(paths: list[Path]) -> int:
    """Read every file, pair keys with certificates, sign and verify. 0 if a pair signed."""
    print(f"uakep {__version__}")
    keys: list[tuple[str, PrivateKey]] = []
    certs: list[tuple[str, Certificate]] = []
    for path in paths:
        print(f"\n{path.name}")
        try:
            data = path.read_bytes()
        except OSError as exc:
            print(f"  ! cannot read the file: {exc.strerror}")
            continue
        if path.suffix.lower() in CERTIFICATE_SUFFIXES:
            try:
                cert = Certificate.load(data)
            except CertificateError as exc:
                print(f"  ! not a certificate uakep can read: {exc}")
                continue
            certs.append((path.name, cert))
            _describe(cert, "certificate")
            continue
        try:
            found, ders = read_key_file(data, getpass.getpass(f"  password for {path.name}: "))
        except UakepError as exc:  # the password, the file, or something uakep does not have
            print(f"  ! {_kind(exc)}: {exc}")
            continue
        print(f"  read OK: {len(found)} key(s), {len(ders)} certificate(s)")
        for number, key in enumerate(found, 1):
            keys.append((f"{path.name} key {number}", key))
            curve = key.curve.name or "explicit parameters"
            print(f"  key {number}: {key.curve.m}-bit curve ({curve})")
        for number, der in enumerate(ders, 1):
            try:
                cert = Certificate(der)
            except CertificateError as exc:
                print(f"  certificate {number}: not readable: {exc}")
                continue
            certs.append((f"{path.name} certificate {number}", cert))
            _describe(cert, f"certificate {number}")

    print("\nKeys matching a certificate; signing pairs sign and verify a test string offline:")
    signed_pairs = 0
    for cert_label, cert in certs:
        try:
            wanted = cert.public_key
        except UakepError:
            continue
        for key_label, key in keys:
            if key.public_key() != wanted:
                continue
            pair = f"  {key_label} + {cert_label}"
            try:
                if not cert.can_sign:
                    print(f"{pair}: a match, but the certificate is not for signing")
                    continue
                signed = cades.sign(TEST_STRING, cades.SigningKey(key, cert))
                digest = cades.verify(signed).digest_algorithm
            except UakepError as exc:
                print(f"{pair}: FAILED: {_kind(exc)}: {exc}")
                continue
            signed_pairs += 1
            print(f"{pair}: sign and verify OK ({_family(digest)})")
    if not signed_pairs:
        print("  none: no key signed with a certificate (Key-6.dat needs its .cer passed too)")
    return 0 if signed_pairs else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m uakep", description="Tools of uakep.")
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")
    checker = commands.add_parser(
        "check",
        help="check, offline, that uakep reads your key files",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    checker.add_argument(
        "files",
        nargs="+",
        type=Path,
        metavar="FILE",
        help="a key file (Key-6.dat, .jks, .pfx, .p12) or a certificate (.cer, .crt, .pem, .der)",
    )
    return check(parser.parse_args(argv).files)


if __name__ == "__main__":
    sys.exit(main())
