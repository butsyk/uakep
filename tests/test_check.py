"""Layer 15: ``python -m uakep check``, the check people run on their own key files.

Its output is meant to be pasted into an issue, so it must say what was read and what failed,
and must leave out the owner's name, РНОКПП, ЄДРПОУ and the certificate's serial number.
"""

import runpy
import sys

import pytest
from asn1crypto import x509

import uakep
from uakep import __main__ as command
from uakep import asn1, cades
from uakep.cades import SignatureError
from uakep.certificate import Certificate
from uakep.curve import DSTU_PB_257
from uakep.dstu4145 import PrivateKey

from .conftest import (
    certificate_for,
    data_file,
    edited_certificate,
    off_curve_key,
    set_extension,
    set_public_key,
)
from .test_containers import (
    EC,
    KEY,
    _jks,
    _key_entry,
    _other_pkcs8,
    _pkcs8,
    _protect,
    sample_jks,
    sample_pfx,
)
from .test_keystore import _pkcs8 as pkcs8_on


def _tax_signer() -> Certificate:
    """The tax samples' signer: a certificate with a name, a РНОКПП and an ЄДРПОУ in it."""
    sd = asn1.ContentInfo.load(data_file("tax", "receipt.xml.signed"))["content"]
    return Certificate(sd["certificates"][0].dump())


@pytest.fixture
def run(monkeypatch, capsys, tmp_path):
    """run(files, passwords) -> (exit code, output); ``files`` maps names to contents."""

    def run(files: dict[str, bytes], passwords: tuple[str, ...] = ()):
        for name, content in files.items():
            (tmp_path / name).write_bytes(content)
        answers = iter(passwords)
        asked = []

        def ask(prompt: str) -> str:
            asked.append(prompt)
            return next(answers)

        monkeypatch.setattr("getpass.getpass", ask)
        code = command.main(["check", *(str(tmp_path / name) for name in files)])
        return code, capsys.readouterr().out, asked

    return run


def test_a_key_file_that_carries_its_certificate(run):
    code, out, asked = run({"key.pfx": sample_pfx()}, ("pw",))
    assert code == 0
    assert asked == ["  password for key.pfx: "]
    assert out.splitlines() == [
        f"uakep {uakep.__version__}",
        "",
        "key.pfx",
        "  read OK: 1 key(s), 1 certificate(s)",
        "  key 1: 257-bit curve (DSTU_PB_257)",
        "  certificate 1: CA 'Адміністратор ІТС ЦЗО (CA TEST)'; signing; ГОСТ 34.311;"
        " 257-bit curve",
        "    valid 2024-03-03 to 2026-03-03; РНОКПП present: False; ЄДРПОУ present: False;"
        " TSA http://ca-test.czo.gov.ua/services/tsp/",
        "",
        "Keys matching a certificate; signing pairs sign and verify a test string offline:",
        "  key.pfx key 1 + key.pfx certificate 1: sign and verify OK (ГОСТ 34.311)",
    ]


def test_keys_and_certificates_are_paired_across_files(run):
    signer = certificate_for(KEY, _tax_signer())
    kupyna = certificate_for(KEY, "DSTU-7564_sign.cer")
    stranger = certificate_for(PrivateKey(DSTU_PB_257, 7))  # a certificate for no key here
    code, out, asked = run(
        {
            "key.p8": _pkcs8(),
            "signer.cer": signer.der,
            "KUPYNA.CER": kupyna.der,
            "x.crt": stranger.der,
        },
        ("",),
    )
    assert code == 0
    assert asked == ["  password for key.p8: "]  # certificates ask for none
    assert "  read OK: 1 key(s), 0 certificate(s)" in out
    assert "  certificate: CA " in out and "РНОКПП present: True; ЄДРПОУ present: True" in out
    assert "  key.p8 key 1 + signer.cer: sign and verify OK (ГОСТ 34.311)" in out
    assert "  key.p8 key 1 + KUPYNA.CER: sign and verify OK (Купина-256)" in out
    assert "+ x.crt" not in out and "none:" not in out
    # Safe to paste: nothing that names the owner.
    assert signer.owner_name and signer.drfo and signer.edrpou
    for private in (signer.owner_name, signer.drfo, signer.edrpou, f"{signer.serial_number:x}"):
        assert private not in out and private.upper() not in out


def test_what_cannot_be_read_is_said_and_the_rest_goes_on(run, tmp_path):
    code, out, _ = run(
        {
            "key.jks": sample_jks(),
            "broken.pem": b"-----BEGIN CERTIFICATE-----\n!\n",
            "notes.txt": b"x",
            "ecdsa.p8": _other_pkcs8(EC),
        },
        ("wrong", "pw", ""),
    )
    assert code == 1
    assert "key.jks\n  ! WrongPasswordError: wrong password, or the key file is damaged\n" in out
    assert "broken.pem\n  ! not a certificate uakep can read: " in out
    assert "notes.txt\n  ! KeyFileError: not a key file uakep can read\n" in out
    # the error's public name, not the private subclass that carries it
    not_dstu = "not a ДСТУ 4145 private key (1.2.840.10045.2.1)"
    assert f"ecdsa.p8\n  ! UnsupportedError: {not_dstu}\n" in out
    assert out.endswith(
        "  none: no key signed with a certificate (Key-6.dat needs its .cer passed too)\n"
    )
    assert str(tmp_path) not in out  # file names only, not where they are


def test_a_missing_file(capsys, tmp_path):
    assert command.main(["check", str(tmp_path / "nowhere" / "key.jks")]) == 1
    out = capsys.readouterr().out
    assert "\nkey.jks\n  ! cannot read the file: " in out and str(tmp_path) not in out


def _usage(usage: set[str]):
    return lambda tbs: set_extension(tbs, "2.5.29.15", x509.KeyUsage(usage).dump())


def _without(oid: str):
    def edit(tbs):
        kept = [e for e in tbs["extensions"] if e["extn_id"].dotted != oid]
        tbs["extensions"] = x509.Extensions(kept)

    return edit


def _ecdsa(tbs):
    tbs["subject_public_key_info"]["algorithm"]["algorithm"] = "1.2.840.10045.2.1"


def _self_signed(tbs):
    tbs["issuer"] = tbs["subject"]


def test_certificates_that_do_not_fit_are_told_apart(run):
    good = certificate_for(KEY).der
    chain = [
        edited_certificate(good, _usage({"key_agreement"})),
        b"\x30\x03\x02\x01\x00",
        edited_certificate(good, _ecdsa),
        edited_certificate(good, lambda tbs: set_extension(tbs, "2.5.29.15", b"\x02\x01\x00")),
        edited_certificate(good, _without("2.5.29.14")),
        edited_certificate(good, _self_signed),
        edited_certificate(good, _without("2.5.29.15")),
        edited_certificate(good, lambda tbs: set_public_key(tbs, key=off_curve_key())),
    ]
    store = _jks(_key_entry(_protect(_pkcs8(), "pw"), chain), 1)
    code, out, _ = run({"key.jks": store}, ("pw",))
    assert code == 0  # the self-signed one still signs
    lines = out.splitlines()
    assert "  read OK: 1 key(s), 8 certificate(s)" in lines
    ca = "CA 'Адміністратор ІТС ЦЗО (CA TEST)'"
    assert f"  certificate 1: {ca}; key_agreement; ГОСТ 34.311; 257-bit curve" in lines
    assert any(line.startswith("  certificate 2: not readable: ") for line in lines)
    not_dstu = "not a ДСТУ 4145 public key (1.2.840.10045.2.1)"
    assert f"  certificate 3: {ca}; signing; ГОСТ 34.311; {not_dstu}" in lines
    assert any(line.startswith("  certificate 4: damaged: cannot read the") for line in lines)
    assert f"  certificate 5: {ca}; signing; ГОСТ 34.311; 257-bit curve" in lines
    assert "  certificate 6: self-signed; signing; ГОСТ 34.311; 257-bit curve" in lines
    assert f"  certificate 7: {ca}; no key usage; ГОСТ 34.311; 257-bit curve" in lines
    assert "  certificate 8: damaged: cannot read the certificate: compressed point is not" in out
    pair = "  key.jks key 1 + key.jks certificate"
    assert f"{pair} 1: a match, but the certificate is not for signing" in lines
    assert not any(line.startswith((f"{pair} 2", f"{pair} 3", f"{pair} 8")) for line in lines)
    assert any(
        line.startswith(f"{pair} 4: FAILED: CertificateError: cannot read") for line in lines
    )
    no_id = "the certificate has no subjectKeyIdentifier to name the signer"
    assert f"{pair} 5: FAILED: CertificateError: {no_id}" in lines
    assert f"{pair} 6: sign and verify OK (ГОСТ 34.311)" in lines
    assert f"{pair} 7: a match, but the certificate is not for signing" in lines
    assert "ТЕСТ Тестовий" not in out  # the self-signed certificate's issuer is its owner


def test_a_key_on_a_curve_of_its_own(run):
    """A key file may spell out a curve that is none of the ten standard ones."""
    c = DSTU_PB_257
    spec = asn1.CurveSpec(
        name="explicit",
        value={
            "field": {"m": c.m, "poly": asn1.Polynomial(name="trinomial", value=12)},
            "a": c.a,
            "b": c.b.to_bytes(33, "little"),
            "n": c.order,
            "bp": c.compress(c.mul(2, c.base)).to_bytes(33, "little"),  # not the standard point
        },
    )
    code, out, _ = run({"key.p8": pkcs8_on(0x5EED, spec)}, ("",))
    assert code == 1
    assert "  key 1: 257-bit curve (explicit parameters)\n" in out


def test_a_signature_uakep_cannot_verify_is_a_failure(run, monkeypatch):
    """What the check is for: it must say so, not stop with a traceback."""

    def refuse(signed):
        raise SignatureError("the signature does not match")

    monkeypatch.setattr(cades, "verify", refuse)
    code, out, _ = run({"key.p8": _pkcs8(), "signer.cer": certificate_for(KEY).der}, ("",))
    assert code == 1
    failed = "FAILED: SignatureError: the signature does not match"
    assert f"  key.p8 key 1 + signer.cer: {failed}\n" in out
    assert "sign and verify OK" not in out and out.count("none: no key signed") == 1


def test_the_command_line(capsys):
    for arguments in ([], ["check"], ["sign", "x"]):
        with pytest.raises(SystemExit) as stopped:
            command.main(arguments)
        assert stopped.value.code == 2
        assert "usage: python -m uakep" in capsys.readouterr().err
    with pytest.raises(SystemExit) as stopped:
        command.main(["check", "--help"])
    assert stopped.value.code == 0
    assert "safe to paste\ninto an issue" in capsys.readouterr().out


def test_python_m_uakep(monkeypatch, capsys, tmp_path):
    (tmp_path / "key.p8").write_bytes(_pkcs8())
    (tmp_path / "signer.cer").write_bytes(certificate_for(KEY).der)
    arguments = ["check", str(tmp_path / "key.p8"), str(tmp_path / "signer.cer")]
    monkeypatch.setattr(sys, "argv", ["python -m uakep", *arguments])
    monkeypatch.setattr("getpass.getpass", lambda prompt: "")
    monkeypatch.delitem(sys.modules, "uakep.__main__")  # run it afresh, as python -m does
    with pytest.raises(SystemExit) as stopped:
        runpy.run_module("uakep", run_name="__main__")
    assert stopped.value.code == 0
    assert "key.p8 key 1 + signer.cer: sign and verify OK" in capsys.readouterr().out
