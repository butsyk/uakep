"""Layer 14: who signed.

verify() refuses a signer whose certificate is not for signing, or was not valid when it signed:
at the checked signature time-stamp, else at its signingTime. Given ``trusted`` CA certificates,
the signer's certificate must be signed by one of them, valid at that time; ``trusted_tsa`` does
the same for the TSA's certificate.

Ground truth: ЦЗО's CAdES-X Long-Full example carries ЦЗО's test CA and root certificates. The CA
signed the certificate of every ЦЗО example's signer. The root signed the CA's certificate and,
itself, the TSA's in the X_Long-Full tokens. The tax sample's TSA certificate is likewise issued
by ЦЗО's real root, not by the signer's CA. That CA's certificate is not published with the
samples, so here the tax samples come from a CA nobody trusts.

ЦЗО's test root and CA of 2025 sign over Купина: the root its own certificate and the CA's, the
CA the two test certificates ЦЗО offers since 2026. No example is signed with those two, so
their chain is checked link by link.

Synthetic chains signed with test keys cover the rest: verify() on a certificate signed over
Купина, CAs and signers outside their validity, a certificate not meant for signing.
"""

from datetime import UTC, datetime

import pytest
from asn1crypto import core, x509

from uakep import asn1, cades, unwrap
from uakep.asn1 import UnsupportedError
from uakep.cades import SignatureError
from uakep.certificate import Certificate, CertificateError
from uakep.curve import DSTU_PB_257, DSTU_PB_431
from uakep.dstu4145 import PrivateKey
from uakep.gost34311 import gost34311
from uakep.kupyna import kupyna256
from uakep.tsp import TimeStampError

from .conftest import (
    LOCAL_TSA_YEARS,
    LocalTsa,
    certificate_for,
    czo_chain,
    data_file,
    edited_certificate,
    issued_by,
    off_curve_key,
    sample_tsa_certificate,
    set_extension,
    set_public_key,
)

_, CA, ROOT = czo_chain()
CZO = [
    f"{alg}_CAdES-{fmt}.p7s"
    for alg in ("DSTU", "DSTU-7564")
    for fmt in ("BES", "T", "C", "X_Long", "X_Long-Full")
]
TEST_TXT = b"Test\r\n"
BES = data_file("czo", "DSTU_CAdES-BES.p7s")  # signingTime 2024-03-04, no time-stamp
FULL = data_file("czo", "DSTU_CAdES-X_Long-Full.p7s")  # a token with its TSA's certificate
NOT_ISSUED = "^the signer's certificate was not issued by a trusted CA$"
TSA_NOT_ISSUED = (
    "^the signature time-stamp does not check out: "
    "the TSA's certificate was not issued by a trusted CA$"
)
LATE = "was issued by a CA whose certificate was not valid at that time$"

KEY = PrivateKey(DSTU_PB_257, 0x5167E5)
TSA_KEY = PrivateKey(DSTU_PB_257, 0x75A)
CA_KEY = PrivateKey(DSTU_PB_257, 0xC0FFEE)
ALWAYS = (datetime(2010, 1, 1, tzinfo=UTC), datetime(2049, 12, 31, tzinfo=UTC))
TEST_CA = certificate_for(CA_KEY, CA, valid=ALWAYS)  # ЦЗО's test CA's name and usage, a test key


def _utc(*args) -> datetime:
    return datetime(*args, tzinfo=UTC)


def _sign(cert: Certificate, *, signing_time=None, tsa=None) -> bytes:
    """Signed data over b"x" by KEY, naming ``cert``; with a signingTime and a token if given."""
    signing = cades._Signing(b"x", cert, KEY.sign)
    if signing_time is not None:
        when = signing_time  # a datetime, or the attribute's value as it should be encoded
        if isinstance(when, datetime):
            when = x509.Time(name="utc_time", value=when)
        inner = asn1.Attributes.load(signing.attrs).contents
        signing.attrs = cades._der(0x31, inner + cades._attribute(asn1.ID_SIGNING_TIME, when))
        signing.signature = KEY.sign(cades._DIGESTS[signing.digest_oid](signing.attrs))
    if tsa is None:
        return signing.signed_data()
    return signing.signed_data(tsa(*signing.timestamp_request()))


def _edited(cert: Certificate, edit) -> Certificate:
    """``cert`` after ``edit(tbs)``. Its key stays, so what it signed still checks out."""
    return Certificate(edited_certificate(cert.der, edit))


def _valid(start: datetime, end: datetime):
    def edit(tbs):
        tbs["validity"] = x509.Validity(
            {
                "not_before": x509.Time(name="utc_time", value=start),
                "not_after": x509.Time(name="utc_time", value=end),
            }
        )

    return edit


def _token_and_signature(signed: bytes) -> tuple[bytes, bytes]:
    signer_info = asn1.ContentInfo.load(signed)["content"]["signer_infos"][0]
    token = next(
        a["values"][0].dump()
        for a in signer_info["unsigned_attrs"]
        if a["type"].dotted == asn1.ID_SIGNATURE_TIMESTAMP
    )
    return token, signer_info["signature"].native


# -- ЦЗО's test CA and root ----------------------------------------------------------------


@pytest.mark.parametrize("name", [*CZO, "DSTU_CAdES-BES_detached.p7s"])
def test_czo_signers_come_from_the_ca(name):
    signed = data_file("czo", name)
    detached = TEST_TXT if "detached" in name else None
    result = cades.verify(signed, detached_content=detached, trusted=[CA])
    assert result.content == TEST_TXT
    assert result.certificate.issuer_der == CA.subject_der
    both = cades.verify(signed, detached_content=detached, trusted=[CA], trusted_tsa=[ROOT])
    if name.endswith("X_Long-Full.p7s"):
        assert both.timestamp.certificate.issuer_der == ROOT.subject_der
    assert unwrap(signed, detached_content=detached, trusted=(CA,), trusted_tsa=(ROOT,)) == TEST_TXT


def test_the_root_vouches_for_the_tsa_and_the_ca_for_the_signer():
    with pytest.raises(SignatureError, match=NOT_ISSUED):
        cades.verify(BES, trusted=[ROOT])
    with pytest.raises(SignatureError, match=NOT_ISSUED):
        cades.verify(BES, trusted=[])
    with pytest.raises(SignatureError, match=TSA_NOT_ISSUED):  # swapped; the token comes first
        cades.verify(FULL, trusted=[ROOT], trusted_tsa=[CA])
    with pytest.raises(SignatureError, match=NOT_ISSUED):  # the TSA passes, the signer does not
        cades.verify(FULL, trusted=[ROOT], trusted_tsa=[ROOT])
    with pytest.raises(SignatureError, match=TSA_NOT_ISSUED):
        cades.verify(FULL, trusted=[CA], trusted_tsa=[CA])
    with pytest.raises(SignatureError, match=TSA_NOT_ISSUED):
        unwrap(FULL, trusted_tsa=[CA])
    with pytest.raises(SignatureError, match=NOT_ISSUED):
        unwrap(FULL, trusted=[ROOT])

    token, signature = _token_and_signature(FULL)
    stamp = cades.check_timestamp(token, signature, trusted=[ROOT])
    assert stamp.certificate.issuer_der == ROOT.subject_der
    with pytest.raises(TimeStampError, match=r"^the TSA's certificate was not issued by a"):
        cades.check_timestamp(token, signature, trusted=[CA])


def test_tax_samples_come_from_a_ca_not_trusted_here():
    receipt = data_file("tax", "receipt.xml.signed")
    with pytest.raises(SignatureError, match=NOT_ISSUED):
        cades.verify(receipt, trusted=[CA])
    with pytest.raises(SignatureError, match=TSA_NOT_ISSUED):  # ЦЗО's real root, not the test one
        cades.verify(receipt, trusted_tsa=[ROOT])
    with pytest.raises(SignatureError, match=NOT_ISSUED):
        cades.verify(data_file("tax", "state-request.json.signed"), trusted=[CA])


def test_a_ca_outside_its_validity_vouches_for_nothing():
    expired = _valid(_utc(2010, 1, 1), _utc(2015, 1, 1))
    with pytest.raises(SignatureError, match=f"^the signer's certificate {LATE}"):
        cades.verify(BES, trusted=[_edited(CA, expired)])
    with pytest.raises(SignatureError, match=f"check out: the TSA's certificate {LATE}"):
        cades.verify(FULL, trusted_tsa=[_edited(ROOT, expired)])
    assert cades.verify(BES, trusted=[_edited(CA, expired), CA])  # a copy valid then does


def test_a_ca_that_may_not_sign_certificates_issued_nothing():
    crl_only = _edited(
        CA, lambda tbs: set_extension(tbs, "2.5.29.15", x509.KeyUsage({"crl_sign"}).dump())
    )
    with pytest.raises(SignatureError, match=NOT_ISSUED):
        cades.verify(BES, trusted=[crl_only])


def test_a_ca_with_another_name_or_key_issued_nothing():
    def rename(tbs):
        tbs["subject"] = x509.Name.build({"common_name": "Інший ЦСК"})

    for impostor in (_edited(CA, rename), TEST_CA):  # TEST_CA: the CA's name, another key
        with pytest.raises(SignatureError, match=NOT_ISSUED):
            cades.verify(BES, trusted=[impostor])


def test_ca_certificates_with_other_keys_are_passed_over():
    def ecdsa(tbs):
        tbs["subject_public_key_info"]["algorithm"]["algorithm"] = "1.2.840.10045.2.1"

    other_kind = _edited(CA, ecdsa)  # the CA's name, an ECDSA key
    assert cades.verify(BES, trusted=[other_kind, CA])
    with pytest.raises(SignatureError, match=NOT_ISSUED):
        cades.verify(BES, trusted=[other_kind])


@pytest.mark.parametrize(
    "damage",
    [
        lambda tbs: set_extension(tbs, "2.5.29.15", b"\x02\x01\x00"),
        lambda tbs: set_public_key(tbs, key=off_curve_key()),
    ],
    ids=["key-usage", "public-key"],
)
def test_a_damaged_trusted_certificate_is_a_certificate_error(damage):
    """A trusted CA certificate is the caller's input, not part of the signed data."""
    with pytest.raises(CertificateError):
        cades.verify(BES, trusted=[_edited(CA, damage)])
    with pytest.raises(CertificateError):
        cades.verify(FULL, trusted_tsa=[_edited(ROOT, damage)])
    with pytest.raises(CertificateError):
        cades.check_timestamp(*_token_and_signature(FULL), trusted=[_edited(ROOT, damage)])


# -- the signer's own certificate -----------------------------------------------------------


def test_the_signer_certificate_must_allow_signing(monkeypatch):
    def agreement_only(tbs):
        set_extension(tbs, "2.5.29.15", x509.KeyUsage({"key_agreement"}).dump())

    cert = _edited(certificate_for(KEY), agreement_only)
    with monkeypatch.context() as patch:  # sign() refuses such a certificate, as verify() does
        patch.setattr(Certificate, "can_sign", True)
        signed = _sign(cert)
    with pytest.raises(SignatureError, match=r"is not for signing \(see its key usage\)$"):
        cades.verify(signed)


def test_the_signer_must_be_valid_at_the_stamped_time():
    stamped = r"^the signer's certificate was not valid when it signed, 2020-07-21T07:37:28\+00:00$"
    with pytest.raises(SignatureError, match=stamped):  # valid 2024-2026; stamped 2020-07-21
        cades.verify(_sign(certificate_for(KEY), tsa=LocalTsa(TSA_KEY)))
    assert cades.verify(_sign(certificate_for(KEY, valid=LOCAL_TSA_YEARS), tsa=LocalTsa(TSA_KEY)))


def test_the_signer_must_be_valid_at_its_signing_time():
    cert = certificate_for(KEY)  # valid 2024-03-03 to 2026-03-03
    with pytest.raises(SignatureError, match=r"not valid when it signed, 2023-05-01T00:00:00\+00"):
        cades.verify(_sign(cert, signing_time=_utc(2023, 5, 1)))
    assert cades.verify(_sign(cert, signing_time=_utc(2025, 5, 1))).signing_time == _utc(2025, 5, 1)
    assert cades.verify(_sign(cert)).signing_time is None  # no time known: nothing to compare


@pytest.mark.parametrize(
    "written", [b"20250501000000", b"00000501000000Z"], ids=["no-zone", "year-0"]
)
def test_a_signing_time_must_have_a_time_zone(written):
    """RFC 5652 wants signingTime in UTC. With no zone, or in the year 0, it dates nothing.

    It is refused where it is read: also when a checked stamp dates the signature, so that
    Verified.signing_time is always a time that can be compared.
    """
    odd = core.GeneralizedTime.load(bytes([0x18, len(written)]) + written)
    cert = certificate_for(KEY, valid=LOCAL_TSA_YEARS)
    refused = r"^the signingTime attribute holds no time with a time zone$"
    with pytest.raises(SignatureError, match=refused):
        cades.verify(_sign(cert, signing_time=odd))
    with pytest.raises(SignatureError, match=refused):
        cades.verify(_sign(cert, signing_time=odd, tsa=LocalTsa(TSA_KEY)))


def test_a_checked_stamp_outranks_the_signing_time():
    """The signer claims its signingTime; the TSA vouches for its stamp, here 2020-07-21."""
    tsa = LocalTsa(TSA_KEY)
    wide = certificate_for(KEY, valid=LOCAL_TSA_YEARS)
    assert cades.verify(_sign(wide, signing_time=_utc(2030, 1, 1), tsa=tsa))
    early = certificate_for(KEY, valid=(_utc(2018, 1, 1), _utc(2020, 1, 1)))
    with pytest.raises(SignatureError, match="not valid when it signed, 2020-07-21"):
        cades.verify(_sign(early, signing_time=_utc(2019, 1, 1), tsa=tsa))


# -- ЦЗО's test root and CA of 2025: every link signed over Купина ---------------------------

KUPYNA_ROOT = Certificate.load(data_file("czo", "CAO-Test-2025.cer"))
KUPYNA_CA = Certificate.load(data_file("czo", "CAO-CA-Test-2025.cer"))


def test_czo_root_of_2025_signed_itself_and_its_ca():
    """The root's key is on the 431-bit curve, so a 256-bit hash is signed with a longer key."""
    for certificate in (KUPYNA_ROOT, KUPYNA_CA):
        assert certificate.signature_algorithm == asn1.DSTU4145_KUPYNA
        assert certificate.authority_key_identifier == KUPYNA_ROOT.subject_key_identifier
        assert cades._issued_by(certificate, KUPYNA_ROOT)
    assert KUPYNA_ROOT.public_key.curve is DSTU_PB_431
    assert not cades._issued_by(KUPYNA_ROOT, KUPYNA_CA)
    assert not cades._issued_by(KUPYNA_CA, KUPYNA_CA)
    assert not cades._issued_by(KUPYNA_CA, ROOT)  # the root of 2021 has another name
    same_name = certificate_for(PrivateKey(DSTU_PB_431, 0xC0FFEE), KUPYNA_ROOT, valid=ALWAYS)
    assert not cades._issued_by(KUPYNA_CA, same_name)  # the root's name, but not its key


@pytest.mark.parametrize("name", ["DSTU-7564_sign.cer", "DSTU-7564_encryption.cer"])
def test_czo_ca_of_2025_issued_the_kupyna_test_certificates(name):
    certificate = Certificate.load(data_file("czo", name))
    assert certificate.signature_algorithm == asn1.DSTU4145_KUPYNA
    assert certificate.authority_key_identifier == KUPYNA_CA.subject_key_identifier
    assert cades._issuer_problem(certificate, (KUPYNA_CA,), _utc(2026, 5, 1)) is None
    late = cades._issuer_problem(certificate, (KUPYNA_CA,), _utc(2025, 12, 1))
    assert late == "was issued by a CA whose certificate was not valid at that time"
    not_issued = "was not issued by a trusted CA"
    for others in ((KUPYNA_ROOT,), (CA, ROOT), (certificate_for(CA_KEY, KUPYNA_CA, valid=ALWAYS),)):
        assert cades._issuer_problem(certificate, others, None) == not_issued

    def renumber(tbs):
        tbs["serial_number"] = tbs["serial_number"].native + 1

    changed = Certificate(edited_certificate(certificate.der, renumber))
    assert cades._issuer_problem(changed, (KUPYNA_CA,), None) == not_issued


# -- synthetic chains -----------------------------------------------------------------------


def _issued_signer(**options) -> Certificate:
    return issued_by(certificate_for(KEY, valid=LOCAL_TSA_YEARS), CA_KEY, TEST_CA, **options)


def test_a_synthetic_chain_with_its_tsa():
    signer = _issued_signer()
    tsa_cert = issued_by(certificate_for(TSA_KEY, sample_tsa_certificate()), CA_KEY, TEST_CA)
    signed = _sign(signer, tsa=LocalTsa(TSA_KEY, certificate=tsa_cert))
    result = cades.verify(signed, trusted=[TEST_CA], trusted_tsa=[TEST_CA])
    assert result.timestamp.certificate == tsa_cert
    with pytest.raises(SignatureError, match=NOT_ISSUED):
        cades.verify(signed, trusted=[CA])  # the same name, but not the key that signed
    unsigned_tsa = LocalTsa(TSA_KEY)  # a copy of the tax TSA's certificate that no one signed
    with pytest.raises(SignatureError, match=TSA_NOT_ISSUED):
        cades.verify(_sign(signer, tsa=unsigned_tsa), trusted_tsa=[TEST_CA])


def test_without_a_known_time_the_ca_validity_is_not_checked():
    expired_ca = certificate_for(CA_KEY, CA, valid=(_utc(2010, 1, 1), _utc(2015, 1, 1)))
    signer = issued_by(certificate_for(KEY), CA_KEY, expired_ca)
    assert cades.verify(_sign(signer), trusted=[expired_ca])  # an offline document: no time
    with pytest.raises(SignatureError, match=f"^the signer's certificate {LATE}"):
        cades.verify(_sign(signer, signing_time=_utc(2025, 1, 1)), trusted=[expired_ca])


def test_certificates_signed_over_kupyna():
    """…3.6.1.1 is ДСТУ 4145 over Купина-256. ЦЗО's CA of 2025 signs so, but nothing it issued
    signed an example; this is the same check through verify()."""
    signer = _issued_signer(algorithm=asn1.DSTU4145_KUPYNA, digest=kupyna256)
    assert cades.verify(_sign(signer), trusted=[TEST_CA])
    over_gost = _issued_signer(algorithm=asn1.DSTU4145_KUPYNA, digest=gost34311)
    with pytest.raises(SignatureError, match=NOT_ISSUED):
        cades.verify(_sign(over_gost), trusted=[TEST_CA])


def test_an_unknown_certificate_signature_algorithm_is_unsupported():
    signer = _issued_signer(algorithm="1.2.840.10045.4.3.2")  # ecdsa-with-SHA256
    assert cades.verify(_sign(signer))  # without trusted, nothing reads it
    with pytest.raises(UnsupportedError, match=r"certificate signature algorithm 1\.2\.840\.10045"):
        cades.verify(_sign(signer), trusted=[TEST_CA])
