"""Layers 8 and 9: CAdES signed data, built and verified.

Ground truth: the tax service's signed samples and ЦЗО's CAdES examples must verify; the
builder must rebuild the tax service's signed JSON sample byte for byte from its content,
certificate and signature value, and its signed attributes for the receipt and Z-report.
"""

from datetime import UTC, datetime

import pytest
from asn1crypto import core, x509

from uakep import asn1, cades
from uakep.asn1 import UnsupportedError
from uakep.cades import SignatureError, SigningKey, Verified
from uakep.certificate import Certificate, CertificateError
from uakep.curve import DSTU_PB_257
from uakep.dstu4145 import PrivateKey
from uakep.gost34311 import gost34311

from .conftest import (
    certificate_for,
    certificate_with_curve,
    data_file,
    edited_certificate,
    set_extension,
    time_limit,
)

TAX = ["receipt.xml.signed", "zreport.xml.signed", "state-request.json.signed"]
CZO_ENVELOPED = [
    f"{alg}_CAdES-{fmt}.p7s"
    for alg in ("DSTU", "DSTU-7564")
    for fmt in ("BES", "T", "C", "X_Long", "X_Long-Full")
]
KEY = PrivateKey(DSTU_PB_257, 0x2A45EAFE4CD469F811737780C57253360FBCC58E134C9A1FDCD10B0E4529A143)
CERT = certificate_for(KEY)
SID = cades._der(0xA0, core.OctetString(CERT.subject_key_identifier).dump())


def _parts(name: str):
    sd = asn1.ContentInfo.load(data_file("tax", name))["content"]
    return (
        sd["encap_content_info"]["content"].native,
        Certificate(sd["certificates"][0].dump()),
        sd["signer_infos"][0],
    )


def _signer_info(
    attrs: bytes | None, *, sid=SID, digest=asn1.GOST34311, signature=asn1.DSTU4145_LE
):
    message = attrs if attrs is not None else b"content"
    return cades._seq(
        core.Integer(1).dump(),
        sid,
        cades._algorithm(digest),
        b"" if attrs is None else b"\xa0" + attrs[1:],
        cades._algorithm(signature),
        core.OctetString(KEY.sign(gost34311(message))).dump(),
    )


def _signed_data(signer_infos: bytes, certificates: bytes = CERT.der, content: bytes = b"content"):
    sd = cades._seq(
        core.Integer(1).dump(),
        cades._der(0x31, cades._algorithm(asn1.GOST34311)),
        cades._seq(
            core.ObjectIdentifier(asn1.ID_DATA).dump(),
            cades._der(0xA0, core.OctetString(content).dump()),
        ),
        cades._der(0xA0, certificates),
        cades._der(0x31, signer_infos),
    )
    return cades._seq(core.ObjectIdentifier(asn1.ID_SIGNED_DATA).dump(), cades._der(0xA0, sd))


def _attrs(*items) -> bytes:
    return cades._der(0x31, b"".join(cades._attribute(oid, value) for oid, value in items))


DIGEST_ATTR = (asn1.ID_MESSAGE_DIGEST, core.OctetString(gost34311(b"content")))


# -- the official samples ----------------------------------------------------------------


@pytest.mark.parametrize("name", TAX)
def test_tax_samples_verify(name):
    result = cades.verify(data_file("tax", name))
    assert result.certificate.owner_name == "Симоненко Валентина Андреевна"
    assert result.digest_algorithm == asn1.GOST34311
    assert result.signing_time is None  # the samples carry no signingTime
    start = b"<?xml" if name.endswith(".xml.signed") else b'{"NumFiscal"'
    assert result.content.startswith(start)


@pytest.mark.parametrize("name", CZO_ENVELOPED)
def test_czo_examples_verify(name):
    result = cades.verify(data_file("czo", name))
    assert result.content == b"Test\r\n"
    assert result.certificate.owner_name == "ТЕСТ Тестовий Тест Тестович"
    expected = cades.KUPYNA_256 if name.startswith("DSTU-7564") else asn1.GOST34311
    assert result.digest_algorithm == expected
    assert result.signing_time.year == 2024


def test_czo_detached_example():
    signed = data_file("czo", "DSTU_CAdES-BES_detached.p7s")
    result = cades.verify(signed, detached_content=data_file("czo", "test.txt"))
    assert result.content == b"Test\r\n"
    with pytest.raises(SignatureError, match="not attached"):
        cades.verify(signed)
    with pytest.raises(SignatureError, match="messageDigest"):
        cades.verify(signed, detached_content=b"Test\n")


def test_json_sample_rebuilt_byte_for_byte():
    content, cert, signer_info = _parts("state-request.json.signed")
    signature = signer_info["signature"].native
    rebuilt = cades.build_signed_data(content, cert, lambda _digest: signature)
    assert rebuilt == data_file("tax", "state-request.json.signed")


@pytest.mark.parametrize("name", TAX)
def test_signed_attributes_match_the_samples(name):
    content, cert, signer_info = _parts(name)
    sample = signer_info["signed_attrs"].dump()
    assert cades.signed_attributes(content, cert) == b"\x31" + sample[1:]


# -- signing ---------------------------------------------------------------------------


def test_sign_and_verify_round_trip():
    key = SigningKey(KEY, CERT)
    signed = cades.sign(b"<CHECK/>", key)
    result = cades.verify(signed)
    assert isinstance(result, Verified)
    assert result.content == b"<CHECK/>"
    assert result.certificate == CERT
    assert result.digest_algorithm == asn1.GOST34311
    # The samples' layout: rebuilding with this signature value gives the same bytes.
    signature = asn1.ContentInfo.load(signed)["content"]["signer_infos"][0]["signature"].native
    assert cades.build_signed_data(b"<CHECK/>", CERT, lambda _d: signature) == signed


def test_kupyna_family_certificate_signs_kupyna():
    key = SigningKey(KEY, certificate_for(KEY, "DSTU-7564_sign.cer"))
    assert cades.verify(cades.sign(b"data", key)).digest_algorithm == cades.KUPYNA_256


def test_signing_key_must_match_its_certificate():
    with pytest.raises(CertificateError, match="not issued for this private key"):
        SigningKey(KEY, certificate_for(PrivateKey(DSTU_PB_257, 777)))


def test_certificate_without_key_id_cannot_sign():
    cert = asn1.Certificate.load(CERT.der)
    tbs = cert["tbs_certificate"]
    tbs["extensions"] = x509.Extensions(
        [e for e in tbs["extensions"] if e["extn_id"].dotted != "2.5.29.14"]
    )
    fields = ("tbs_certificate", "signature_algorithm", "signature_value")
    no_ski = Certificate(asn1.Certificate({k: cert[k] for k in fields}).dump())
    with pytest.raises(CertificateError, match="subjectKeyIdentifier"):
        cades.build_signed_data(b"x", no_ski, KEY.sign)


def test_a_certificate_that_is_not_for_signing_cannot_sign():
    """verify() refuses such a signer, so sign() does not make its signature."""
    template = Certificate.load(data_file("czo", "DSTU_encryption.cer"))  # ЦЗО's, for encryption
    assert template.key_usage == {"key_agreement"}
    key = PrivateKey(template.public_key.curve, 0x5EED)
    encryption = certificate_for(key, "DSTU_encryption.cer")
    pair = SigningKey(key, encryption)  # the pair fits; the use does not
    with pytest.raises(CertificateError, match=r"^the certificate is not for signing \(see its"):
        cades.sign(b"x", pair)
    with pytest.raises(CertificateError, match="is not for signing"):
        cades.build_signed_data(b"x", encryption, key.sign)


# -- verification failures -------------------------------------------------------------


def _flip(data: bytes, needle: bytes) -> bytes:
    i = data.index(needle)
    return data[:i] + bytes([needle[0] ^ 1]) + needle[1:] + data[i + len(needle) :]


def test_tampering_is_detected():
    signed = cades.sign(b"<CHECK>25.00</CHECK>", SigningKey(KEY, CERT))
    with pytest.raises(SignatureError, match="messageDigest"):
        cades.verify(_flip(signed, b"25.00"))
    signature = asn1.ContentInfo.load(signed)["content"]["signer_infos"][0]["signature"].native
    with pytest.raises(SignatureError, match="does not match"):
        cades.verify(_flip(signed, signature[:8]))


def test_wrong_or_missing_certificate():
    other = certificate_for(PrivateKey(DSTU_PB_257, 4242))
    with pytest.raises(SignatureError, match="does not match"):
        cades.verify(cades.build_signed_data(b"x", other, KEY.sign))  # names `other`
    stranger = cades._der(0xA0, core.OctetString(b"\x00" * 32).dump())
    with pytest.raises(SignatureError, match="not in the signed data"):
        cades.verify(_signed_data(_signer_info(_attrs(DIGEST_ATTR), sid=stranger)))
    without = _signed_data(_signer_info(_attrs(DIGEST_ATTR)), certificates=b"")
    with pytest.raises(SignatureError, match="not in the signed data"):  # for TSAs only
        cades.verify(without, tsa_certificates=[CERT])


def _names(certificate: Certificate):
    """The signingCertificateV2 value that names ``certificate`` by its hash."""
    return asn1.Attributes.load(cades.signed_attributes(b"content", certificate))[2]["values"][0]


def test_the_signed_attribute_tells_certificates_with_one_identifier_apart():
    """A certificate issued again for the same key keeps its key identifier, so two can fit
    one signer. The signed signingCertificateV2 attribute holds the hash of the one that signed.
    """
    later = (datetime(2030, 1, 1, tzinfo=UTC), datetime(2032, 1, 1, tzinfo=UTC))
    reissued = certificate_for(KEY, valid=later)
    assert reissued.subject_key_identifier == CERT.subject_key_identifier and reissued != CERT
    for named, other in ((CERT, reissued), (reissued, CERT)):
        attrs = _attrs(DIGEST_ATTR, (asn1.ID_SIGNING_CERTIFICATE_V2, _names(named)))
        for certificates in (other.der + named.der, named.der + other.der):
            signed = _signed_data(_signer_info(attrs), certificates=certificates)
            assert cades.verify(signed).certificate == named
    # Without the attribute nothing tells them apart, and the first is taken.
    both = reissued.der + CERT.der
    signed = _signed_data(_signer_info(_attrs(DIGEST_ATTR)), certificates=both)
    assert cades.verify(signed).certificate == reissued
    assert cades.verify(_signed_data(_signer_info(None), certificates=both)).certificate == reissued
    # Naming a third certificate fits neither.
    stranger = certificate_for(PrivateKey(DSTU_PB_257, 99))
    attrs = _attrs(DIGEST_ATTR, (asn1.ID_SIGNING_CERTIFICATE_V2, _names(stranger)))
    with pytest.raises(SignatureError, match="another certificate"):
        cades.verify(_signed_data(_signer_info(attrs), certificates=both))


def test_a_certificate_with_an_unreadable_key_identifier_fits_no_signer():
    """Other certificates travel with the signer's. Damage in one of them is not the signer's."""
    other = certificate_for(PrivateKey(DSTU_PB_257, 99))
    damaged = edited_certificate(
        other.der, lambda tbs: set_extension(tbs, "2.5.29.14", core.Integer(5).dump())
    )
    for certificates in (damaged + CERT.der, CERT.der + damaged):
        signed = _signed_data(_signer_info(_attrs(DIGEST_ATTR)), certificates=certificates)
        assert cades.verify(signed).certificate == CERT
    alone = _signed_data(_signer_info(_attrs(DIGEST_ATTR)), certificates=damaged)
    with pytest.raises(SignatureError, match="not in the signed data"):
        cades.verify(alone)


def test_signer_identifier_forms():
    ias = asn1.IssuerAndSerialNumber(
        {
            "issuer": asn1.Certificate.load(CERT.der)["tbs_certificate"]["issuer"],
            "serial_number": CERT.serial_number,
        }
    ).dump()
    implicit = cades._der(0x80, CERT.subject_key_identifier)  # RFC 5652's form
    for sid in (SID, ias, implicit):
        assert cades.verify(_signed_data(_signer_info(_attrs(DIGEST_ATTR), sid=sid))).content
    with pytest.raises(SignatureError, match="unknown signer identifier"):
        cades.verify(_signed_data(_signer_info(_attrs(DIGEST_ATTR), sid=cades._der(0x81, b"\x01"))))


def test_without_signed_attributes_the_content_is_signed():
    assert cades.verify(_signed_data(_signer_info(None))).content == b"content"


def test_attribute_checks():
    def verify(*items):
        return cades.verify(_signed_data(_signer_info(_attrs(*items))))

    with pytest.raises(SignatureError, match="lack messageDigest"):
        verify((asn1.ID_CONTENT_TYPE, core.ObjectIdentifier(asn1.ID_DATA)))
    with pytest.raises(SignatureError, match="contentType"):
        verify(DIGEST_ATTR, (asn1.ID_CONTENT_TYPE, core.ObjectIdentifier("1.2.3")))
    when = x509.Time(name="utc_time", value=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC))
    assert verify(DIGEST_ATTR, (asn1.ID_SIGNING_TIME, when)).signing_time == datetime(
        2026, 1, 2, 3, 4, 5, tzinfo=UTC
    )
    other = certificate_for(PrivateKey(DSTU_PB_257, 99))
    ess_other = asn1.Attributes.load(cades.signed_attributes(b"content", other))[2]["values"][0]
    with pytest.raises(SignatureError, match="another certificate"):
        verify(DIGEST_ATTR, (asn1.ID_SIGNING_CERTIFICATE_V2, ess_other))
    sha256_default = asn1.SigningCertificateV2({"certs": [{"cert_hash": b"\x00" * 32}]})
    with pytest.raises(UnsupportedError, match="signingCertificateV2"):
        verify(DIGEST_ATTR, (asn1.ID_SIGNING_CERTIFICATE_V2, sha256_default))


def test_malformed_attribute_values_are_signature_errors():
    """Attribute values are parsed late; an empty set or a wrong type must not leak out."""

    def empty(oid):
        return cades._seq(core.ObjectIdentifier(oid).dump(), b"\x31\x00")

    digest = cades._attribute(*DIGEST_ATTR)
    no_certs = asn1.SigningCertificateV2({"certs": []})
    for attributes in (
        empty(asn1.ID_MESSAGE_DIGEST),
        cades._attribute(asn1.ID_MESSAGE_DIGEST, core.Integer(5)),
        digest + empty(asn1.ID_CONTENT_TYPE),
        digest + cades._attribute(asn1.ID_CONTENT_TYPE, core.Integer(5)),
        digest + empty(asn1.ID_SIGNING_TIME),
        digest + cades._attribute(asn1.ID_SIGNING_TIME, core.OctetString(b"x")),
        digest + empty(asn1.ID_SIGNING_CERTIFICATE_V2),
        digest + cades._attribute(asn1.ID_SIGNING_CERTIFICATE_V2, no_certs),
        digest + cades._attribute(asn1.ID_SIGNING_CERTIFICATE_V2, core.Integer(5)),
    ):
        with pytest.raises(SignatureError, match=r"^cannot read the signed data: "):
            cades.verify(_signed_data(_signer_info(cades._der(0x31, attributes))))


def _forged(certificate: Certificate) -> bytes:
    """Signed data naming ``certificate``, with a junk signature: it takes no key to make."""
    return cades.build_signed_data(b"content", certificate, lambda digest: b"\x01" * 64)


@pytest.mark.parametrize(
    ("m", "k", "base", "error"),
    [
        # t^257 + t + 1 is divisible by t^2 + t + 1: inverting x^2 for x = t^3 + t^2 + t,
        # which shares that factor, never returned
        (257, 1, 0b1110, "not irreducible"),
        # t^256 + t^2 + 1 = (t^128 + t + 1)^2: x = t^129 + t^2 + t squares to zero there
        (256, 2, (1 << 129) | 0b110, "not irreducible"),
        (100_003, 1, 2, "field degree 100003 is outside"),
        (-257, 12, 2, "field degree -257 is outside"),
    ],
)
def test_a_made_up_curve_in_the_certificate_is_a_signature_error(m, k, base, error):
    for a in (0, 1):  # one of the two keeps x as given when the point is decompressed
        certificate = certificate_with_curve(
            m, k, a, b"\x05", DSTU_PB_257.order, base.to_bytes(33, "little")
        )
        with pytest.raises(SignatureError, match=error), time_limit(5):
            cades.verify(_forged(certificate))


def test_oversized_curve_numbers_in_the_certificate_are_signature_errors():
    c = DSTU_PB_257
    b = c.b.to_bytes(33, "little")
    base = c.compress(c.base).to_bytes(33, "little")
    long_b = certificate_with_curve(257, 12, c.a, b + b"\x01", c.order, base)
    with pytest.raises(SignatureError, match="coefficient b"):
        cades.verify(_forged(long_b))
    # with an order this long, a signature as long would be a scalar of a million bits
    long_order = certificate_with_curve(257, 12, c.a, b, 1 << 1_000_000, base)
    with pytest.raises(SignatureError, match="order does not fit"):
        cades.verify(_forged(long_order))
    # the same numbers, in range, are the tax samples' TSA curve: read without complaint
    assert certificate_with_curve(257, 12, c.a, b, c.order, base).public_key.curve is c


def test_unsupported_algorithms():
    attrs = _attrs(DIGEST_ATTR)
    with pytest.raises(UnsupportedError, match="digest algorithm"):
        cades.verify(_signed_data(_signer_info(attrs, digest="1.2.804.2.1.1.1.1.2.9")))
    with pytest.raises(UnsupportedError, match="signature algorithm"):
        cades.verify(_signed_data(_signer_info(attrs, signature="1.2.840.10045.4.3.2")))


def test_rejects_what_is_not_exactly_one_signature():
    for garbage in (b"", b"\x30\x03\x02\x01\x00"):
        with pytest.raises(SignatureError, match="cannot read"):
            cades.verify(garbage)
    data_info = asn1.ContentInfo(
        {"content_type": asn1.ID_DATA, "content": core.OctetString(b"x")}
    ).dump()
    with pytest.raises(SignatureError, match="not signed data"):
        cades.verify(data_info)
    one = _signer_info(_attrs(DIGEST_ATTR))
    with pytest.raises(SignatureError, match="exactly one"):
        cades.verify(_signed_data(one + one))


def test_skips_entries_that_are_not_certificates():
    attribute_cert = cades._der(0xA1, b"\x05\x00")  # [1]: an attribute certificate slot
    signed = _signed_data(_signer_info(_attrs(DIGEST_ATTR)), certificates=attribute_cert + CERT.der)
    assert cades.verify(signed).certificate == CERT
