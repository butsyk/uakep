"""Layer 7: certificates.

Ground truth: real certificates in the tax service's samples and ЦЗО's test examples. Their
subjectKeyIdentifier is the CA's ГОСТ 34.311 hash of the public key, and ЦЗО's test root and CA
certificates (inside the CAdES-X Long-Full example) carry real ДСТУ 4145 signatures over the
whole chain, on both the 257-bit and 431-bit curves.
"""

import base64
from datetime import UTC, date, datetime, timedelta, timezone

import pytest
from asn1crypto import core, x509

from uakep import asn1, cades
from uakep.asn1 import UnsupportedError
from uakep.certificate import Certificate, CertificateError
from uakep.curve import DSTU_PB_257, DSTU_PB_431
from uakep.gost28147 import DEFAULT_SBOX, pack_sbox
from uakep.gost34311 import gost34311

from . import conftest
from .conftest import (
    CERTIFICATE_FIELDS,
    data_file,
    edited_certificate,
    off_curve_key,
    set_extension,
    set_public_key,
)


def _signed_data(*path):
    return asn1.ContentInfo.load(data_file(*path))["content"]


def _gost_key_id(cert: Certificate) -> bytes:
    pub = cert.public_key
    raw = pub.compressed().to_bytes((pub.curve.m + 7) // 8, "little")
    return gost34311(core.OctetString(raw).dump())


@pytest.fixture(scope="module")
def tax_signer():
    return Certificate(_signed_data("tax", "receipt.xml.signed")["certificates"][0].dump())


@pytest.fixture(scope="module")
def tax_tsa():
    sd = _signed_data("tax", "receipt.xml.signed")
    token = sd["signer_infos"][0]["unsigned_attrs"][0]["values"][0]
    return Certificate(asn1.ContentInfo.load(token.dump())["content"]["certificates"][0].dump())


@pytest.fixture(scope="module")
def czo_chain():
    """(signer, CA, root) from ЦЗО's CAdES-X Long-Full example."""
    return conftest.czo_chain()


def test_tax_signer_certificate(tax_signer):
    c = tax_signer
    assert c.owner_name == "Симоненко Валентина Андреевна"
    assert c.drfo == "1089999992"
    assert c.edrpou == "10899999"
    assert c.subject["title"] == "Головний бухгалтер"
    assert c.issuer["common_name"] == 'АЦСК ТОВ "Центр сертифікації ключів "Україна"'
    assert c.serial_number == 0x52DB1D0700000000000000000000000000000001
    assert c.not_before == datetime(2019, 12, 19, 10, 15, 55, tzinfo=UTC)
    assert c.not_after == datetime(2021, 12, 18, 21, 59, 59, tzinfo=UTC)
    assert c.is_valid_at(datetime(2020, 7, 21, tzinfo=UTC))
    assert not c.is_valid_at(datetime(2026, 1, 1, tzinfo=UTC))
    assert c.key_usage == {"digital_signature", "non_repudiation"} and c.can_sign
    assert c.extended_key_usage == {"1.2.804.2.1.1.1.11.36865753.2"}
    assert c.tsp_url == "http://uakey.com.ua/services/tsp/"
    assert c.ocsp_url == "http://uakey.com.ua/services/ocsp/"
    assert c.public_key_algorithm == asn1.DSTU4145_LE
    assert c.signature_algorithm == asn1.DSTU4145_LE
    assert c.public_key.curve is DSTU_PB_257
    assert c.public_key is c.public_key  # decoded once, then kept
    assert c.dke is None
    assert c.authority_key_identifier.hex().startswith("94c65777724dab0c")
    # The CA computed this identifier from the key; uakep must decode the same key.
    assert c.subject_key_identifier == _gost_key_id(c)
    assert (
        c.subject_key_identifier.hex()
        == "49e704cb0cac46f4f9ab4d8d1ec3c62ae9010a0cce07d7d5eeee06daed0de862"
    )


def test_tsa_certificate_with_explicit_curve_and_dke(tax_tsa):
    assert tax_tsa.public_key.curve is DSTU_PB_257  # explicit parameters, recognised
    assert tax_tsa.dke == pack_sbox(DEFAULT_SBOX)
    assert tax_tsa.extended_key_usage == {"1.3.6.1.5.5.7.3.8"}  # id-kp-timeStamping
    assert tax_tsa.subject_key_identifier == _gost_key_id(tax_tsa)
    assert tax_tsa.drfo is None and tax_tsa.edrpou is None


@pytest.mark.parametrize(
    ("name", "curve", "usage"),
    [
        ("DSTU_sign.cer", DSTU_PB_257, {"digital_signature", "non_repudiation"}),
        ("DSTU_encryption.cer", DSTU_PB_431, {"key_agreement"}),
    ],
)
def test_czo_owner_certificates(name, curve, usage):
    c = Certificate.load(data_file("czo", name))
    assert c.owner_name == "ТЕСТ Тестовий Тест Тестович"
    assert c.public_key.curve is curve
    assert c.key_usage == usage
    assert c.can_sign == ("digital_signature" in usage)
    assert c.tsp_url == "http://ca-test.czo.gov.ua/services/tsp/"
    assert c.subject_key_identifier == _gost_key_id(c)
    assert c.drfo is None and c.edrpou is None


def test_certificate_chain_signatures(czo_chain):
    signer, ca, root = czo_chain
    assert ca.owner_name == "Адміністратор ІТС ЦЗО (CA TEST)"
    assert root.owner_name == "Центральний засвідчувальний орган (ROOT TEST)"
    assert (ca.public_key.curve, root.public_key.curve) == (DSTU_PB_257, DSTU_PB_431)
    assert signer.authority_key_identifier == ca.subject_key_identifier
    assert ca.authority_key_identifier == root.subject_key_identifier

    def signed_by(cert, issuer):
        return issuer.public_key.verify(gost34311(cert.tbs_der), cert.signature)

    assert signed_by(signer, ca)
    assert signed_by(ca, root)
    assert signed_by(root, root)  # self-signed, 431-bit curve
    assert not signed_by(signer, root)
    tampered = bytearray(signer.tbs_der)
    tampered[-40] ^= 1
    assert not ca.public_key.verify(gost34311(bytes(tampered)), signer.signature)


def test_load_der_pem_and_base64():
    der = data_file("czo", "DSTU_sign.cer")
    b64 = base64.b64encode(der)
    pem = b"-----BEGIN CERTIFICATE-----\n" + b64 + b"\n-----END CERTIFICATE-----\n"
    assert Certificate.load(der) == Certificate.load(pem) == Certificate.load(b64)
    assert Certificate.load(b"  " + b64[:40] + b"\r\n" + b64[40:] + b"\n") == Certificate.load(der)
    # ЦЗО serves its current ДСТУ 7564 certificates as bare base64
    kupyna = Certificate.load(data_file("czo", "DSTU-7564_sign.cer"))
    assert kupyna.signature_algorithm == asn1.DSTU4145_KUPYNA
    assert kupyna.owner_name == "TEST TEST Testov Test"
    assert hash(kupyna) == hash(Certificate.load(data_file("czo", "DSTU-7564_sign.cer")))
    assert kupyna != Certificate.load(der) and kupyna != "certificate"


@pytest.mark.parametrize("data", [b"", b"not a certificate!", b"\x30\x03\x02\x01\x00", b"%%%%"])
def test_rejects_garbage(data):
    with pytest.raises(CertificateError):
        Certificate.load(data)


def test_certificate_without_extensions():
    def drop(tbs):
        tbs["extensions"] = None

    c = Certificate(edited_certificate(data_file("czo", "DSTU_sign.cer"), drop))
    assert c.key_usage == frozenset() and not c.can_sign
    assert c.extended_key_usage == frozenset()
    assert c.subject_key_identifier is None and c.authority_key_identifier is None
    assert c.tsp_url is None and c.ocsp_url is None
    assert c.drfo is None and c.edrpou is None


def test_tax_numbers_from_the_subject():
    """Newer profiles carry РНОКПП and ЄДРПОУ in the subject (TINUA-/NTRUA- prefixes)."""
    from asn1crypto import x509

    def rename(tbs):
        tbs["subject"] = x509.Name.build(
            {
                "common_name": "Тест",
                "serial_number": "TINUA-1234567890",
                "organization_identifier": "NTRUA-12345678",
            }
        )

    c = Certificate(edited_certificate(data_file("czo", "DSTU_sign.cer"), rename))
    assert (c.drfo, c.edrpou) == ("1234567890", "12345678")
    assert repr(c).startswith("Certificate(owner='Тест', serial=")


def test_non_dstu_key_is_unsupported():
    def ecdsa(tbs):
        tbs["subject_public_key_info"]["algorithm"]["algorithm"] = "1.2.840.10045.2.1"

    c = Certificate(edited_certificate(data_file("czo", "DSTU_sign.cer"), ecdsa))
    with pytest.raises(UnsupportedError):
        c.public_key  # noqa: B018
    with pytest.raises(UnsupportedError):
        c.dke  # noqa: B018


def test_issuer_der_is_the_issuers_subject_bytes(czo_chain):
    signer, ca, root = czo_chain
    assert signer.issuer_der == asn1.Certificate.load(ca.der)["tbs_certificate"]["subject"].dump()
    assert signer.issuer_der == ca.subject_der and ca.issuer_der == root.subject_der
    assert signer.subject_der != ca.subject_der


def test_info_access_without_the_wanted_method():
    from asn1crypto import x509

    repository = asn1.InfoAccess(
        [
            {
                "access_method": "1.3.6.1.5.5.7.48.5",  # caRepository
                "access_location": x509.GeneralName(
                    name="uniform_resource_identifier", value="http://example.com/"
                ),
            }
        ]
    ).dump()

    def edit(tbs):
        set_extension(tbs, "1.3.6.1.5.5.7.1.11", repository)

    c = Certificate(edited_certificate(data_file("czo", "DSTU_sign.cer"), edit))
    assert c.tsp_url is None


def test_directory_attributes_skip_empty_values():
    attrs = asn1.DirectoryAttributes(
        [
            {"type": "1.2.804.2.1.1.1.11.1.4.2.1", "values": []},
            {"type": "1.2.804.2.1.1.1.11.1.4.7.1", "values": [core.PrintableString("2222222222")]},
        ]
    ).dump()

    def edit(tbs):
        set_extension(tbs, "2.5.29.9", attrs)

    c = Certificate(edited_certificate(data_file("czo", "DSTU_sign.cer"), edit))
    assert c.drfo == "2222222222"  # the second РНОКПП OID
    assert c.edrpou is None


# -- damage that shows up only when a field is read ------------------------------------------
#
# asn1crypto parses lazily: a certificate with a broken extension or key is made without an
# error, and the error comes when that field is first read. It must be a CertificateError.

SIGN_CER = data_file("czo", "DSTU_sign.cer")
NOT_AN_ALGORITHM = b"\x30\x03\x02\x01\x05"  # SEQUENCE { INTEGER 5 }


def _in_tbs(edit):
    return lambda der: edited_certificate(der, edit)


def _garbage_extension(oid: str):
    return _in_tbs(lambda tbs: set_extension(tbs, oid, b"\x01\x02\x03"))


def _non_ascii_url(tbs):
    location = cades._der(0x86, "тест".encode())  # [6] IA5String, with bytes that are not ASCII
    method = core.ObjectIdentifier("1.3.6.1.5.5.7.48.3").dump()
    set_extension(tbs, "1.3.6.1.5.5.7.1.11", cades._seq(cades._seq(method, location)))


def _outside_tbs(*, algorithm: bytes | None = None, signature: bytes | None = None):
    def rebuilt(der: bytes) -> bytes:
        cert = asn1.Certificate.load(der)
        return cades._seq(
            cert["tbs_certificate"].dump(),
            algorithm or cert["signature_algorithm"].dump(),
            signature or cert["signature_value"].dump(),
        )

    return rebuilt


LATE_DAMAGE = {
    "key usage": (_garbage_extension("2.5.29.15"), {"key_usage", "can_sign"}),
    "extended key usage": (_garbage_extension("2.5.29.37"), {"extended_key_usage"}),
    "subject key identifier": (_garbage_extension("2.5.29.14"), {"subject_key_identifier"}),
    "authority key identifier": (_garbage_extension("2.5.29.35"), {"authority_key_identifier"}),
    "directory attributes": (_garbage_extension("2.5.29.9"), {"drfo", "edrpou"}),
    "subject info access": (_garbage_extension("1.3.6.1.5.5.7.1.11"), {"tsp_url"}),
    "authority info access": (_garbage_extension("1.3.6.1.5.5.7.1.1"), {"ocsp_url"}),
    "URL that is not ASCII": (_in_tbs(_non_ascii_url), {"tsp_url"}),
    "key algorithm": (
        _in_tbs(lambda tbs: set_public_key(tbs, algorithm=NOT_AN_ALGORITHM)),
        {"public_key_algorithm", "public_key", "dke"},
    ),
    "key parameters": (
        _in_tbs(
            lambda tbs: set_public_key(
                tbs,
                algorithm=cades._seq(
                    core.ObjectIdentifier(asn1.DSTU4145_LE).dump(), core.Integer(5).dump()
                ),
            )
        ),
        {"public_key", "dke"},
    ),
    "ДКЕ that is not one octet string": (
        _in_tbs(
            lambda tbs: set_public_key(
                tbs,
                algorithm=cades._seq(
                    core.ObjectIdentifier(asn1.DSTU4145_LE).dump(),
                    cades._seq(
                        core.ObjectIdentifier("1.2.804.2.1.1.1.1.3.1.1.2.6").dump(),
                        b"\x24\x03\x02\x01\x05",  # a constructed OCTET STRING holding an INTEGER
                    ),
                ),
            )
        ),
        {"dke"},
    ),
    "key that is not an octet string": (
        _in_tbs(lambda tbs: set_public_key(tbs, key=b"\x03\x03\x00\x01\x02")),
        {"public_key"},
    ),
    "key off the curve": (
        _in_tbs(lambda tbs: set_public_key(tbs, key=off_curve_key())),
        {"public_key"},
    ),
    "signature algorithm": (_outside_tbs(algorithm=NOT_AN_ALGORITHM), {"signature_algorithm"}),
    "signature": (_outside_tbs(signature=b"\x03\x03\x00\x01\x02"), {"signature"}),
}


@pytest.mark.parametrize("case", LATE_DAMAGE)
def test_damage_found_late_is_a_certificate_error(case):
    damage, broken = LATE_DAMAGE[case]
    c = Certificate(damage(SIGN_CER))  # made without an error
    failed = set()
    for name in CERTIFICATE_FIELDS:
        try:
            getattr(c, name)
        except CertificateError as exc:
            failed.add(name)
            assert str(exc).count("cannot read the certificate: ") == 1, name
    assert failed == broken  # and every other field still reads


def test_tax_numbers_given_twice_are_no_number():
    """Two serialNumber values reach us as a list, not a string."""
    from asn1crypto import x509

    def part(kind: str, value: str):
        pair = x509.NameTypeAndValue({"type": kind, "value": core.PrintableString(value)})
        return x509.RelativeDistinguishedName([pair])

    def rename(tbs):
        tbs["subject"] = x509.Name(
            name="",
            value=x509.RDNSequence(
                [
                    part("serial_number", "TINUA-1234567890"),
                    part("serial_number", "TINUA-0987654321"),
                    part("organization_identifier", "NTRUA-12345678"),
                    part("organization_identifier", "NTRUA-87654321"),
                ]
            ),
        )

    c = Certificate(edited_certificate(SIGN_CER, rename))
    assert c.subject["serial_number"] == ["TINUA-1234567890", "TINUA-0987654321"]
    assert c.drfo is None and c.edrpou is None


def test_is_valid_at_needs_a_time_zone(tax_signer):
    """Without a zone the time is anyone's guess, and uakep does not guess."""
    for when in (datetime(2020, 7, 21), date(2020, 7, 21), "2020-07-21", None):
        with pytest.raises(TypeError, match=r"^is_valid_at\(\) needs a datetime with a time zone"):
            tax_signer.is_valid_at(when)
    kyiv = timezone(timedelta(hours=3))
    assert tax_signer.is_valid_at(datetime(2020, 7, 21, tzinfo=kyiv))
    # valid until 2021-12-18 21:59:59 UTC, which is 00:59:59 the next day in Kyiv
    assert tax_signer.is_valid_at(datetime(2021, 12, 19, 0, 59, 59, tzinfo=kyiv))
    assert not tax_signer.is_valid_at(datetime(2021, 12, 19, 1, 0, 0, tzinfo=kyiv))


def test_a_certificate_is_made_from_bytes_only():
    der = data_file("czo", "DSTU_sign.cer")
    for wrong in ("MIIF", 5, None):  # bytes(5) is five zero bytes, not a mistake Python reports
        name = type(wrong).__name__
        with pytest.raises(TypeError, match=rf"^der must be bytes, not {name}$"):
            Certificate(wrong)
        with pytest.raises(TypeError, match=rf"^data must be bytes, not {name}$"):
            Certificate.load(wrong)
    for kind in (bytearray, memoryview):
        assert Certificate(kind(der)) == Certificate.load(kind(der)) == Certificate(der)


@pytest.mark.parametrize(
    ("not_before", "not_after"),
    [(b"20240303220000", b"20260303220000Z"), (b"20240303220000Z", b"20260303220000")],
    ids=["not-before", "not-after"],
)
def test_validity_dates_without_a_time_zone_are_refused(not_before, not_after):
    """RFC 5280 wants them in UTC. With no zone they cannot be compared with any time, and
    is_valid_at() used to fail with Python's own TypeError."""

    def local_time(tbs):
        dates = cades._seq(cades._der(0x18, not_before), cades._der(0x18, not_after))
        tbs["validity"] = x509.Validity.load(dates)

    damaged = edited_certificate(data_file("czo", "DSTU_sign.cer"), local_time)
    with pytest.raises(CertificateError, match=r"^the certificate's validity dates name no time"):
        Certificate(damaged)
