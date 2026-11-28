"""Layer 12: signature time-stamps in CAdES, checked and added.

Ground truth: the receipt and Z-report samples carry real tokens with their TSA's certificate,
and ЦЗО's X_Long-Full examples carry tokens in both families with theirs. The builder must
rebuild the receipt and Z-report samples byte for byte, token included.
"""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from asn1crypto import core, x509
from asn1crypto import tsp as tsp_asn1

from uakep import asn1, cades, tsp, unwrap
from uakep.asn1 import UnsupportedError
from uakep.cades import SignatureError, SigningKey
from uakep.certificate import Certificate, CertificateError
from uakep.curve import DSTU_PB_257
from uakep.dstu4145 import PrivateKey
from uakep.gost34311 import gost34311
from uakep.kupyna import kupyna256
from uakep.tsp import TimeStamp, TimeStampError

from .conftest import (
    LOCAL_TSA_YEARS,
    SAMPLE_STAMP_TIME,
    TEST_TSA_POLICY,
    LocalTsa,
    certificate_for,
    czo_chain,
    data_file,
    edited_certificate,
    off_curve_key,
    sample_tsa_certificate,
    set_extension,
    set_public_key,
    timestamp_response,
    tst_info,
)

KEY = PrivateKey(DSTU_PB_257, 0x2A45EAFE4CD469F811737780C57253360FBCC58E134C9A1FDCD10B0E4529A143)
CERT = certificate_for(KEY, valid=LOCAL_TSA_YEARS)  # names ЦЗО's test TSA in subjectInfoAccess
TSA_KEY = PrivateKey(
    DSTU_PB_257, 0x5D1C0A7B3E29F4686C10B8E6F3A2D4C1B0E9F8A7D6C5B4A39281706F5E4D3C2B
)
CZO_TSA_URL = "http://ca-test.czo.gov.ua/services/tsp/"
UKRAINE_TSA = 'TSP-сервер АЦСК ТОВ "Центр сертифікації ключів "Україна"'
CZO_TSA = "TSP-сервер Адміністратора ІТС ЦЗО (CA TEST)"


def _sample(name: str):
    """(content, certificate, signature value, token) of a tax sample."""
    sd = asn1.ContentInfo.load(data_file("tax", name))["content"]
    signer_info = sd["signer_infos"][0]
    return (
        sd["encap_content_info"]["content"].native,
        Certificate(sd["certificates"][0].dump()),
        signer_info["signature"].native,
        signer_info["unsigned_attrs"][0]["values"][0].dump(),
    )


def _signature(signed: bytes) -> bytes:
    return asn1.ContentInfo.load(signed)["content"]["signer_infos"][0]["signature"].native


SIGNING = cades._Signing(b"content", CERT, KEY.sign)


def _with_tokens(*tokens: bytes) -> bytes:
    """CAdES over b"content" by KEY, carrying ``tokens`` as signature time-stamps."""
    attrs = b"".join(cades.timestamp_attribute(token) for token in tokens)
    return SIGNING._assemble(cades._der(0xA1, attrs))


# -- the official samples ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "when", "serial"),
    [
        ("receipt.xml.signed", datetime(2020, 7, 21, 7, 37, 28, tzinfo=UTC), 0xCC173A26),
        ("zreport.xml.signed", datetime(2020, 7, 21, 7, 44, 1, tzinfo=UTC), 0xC6643A26),
    ],
)
def test_tax_samples_carry_a_checked_timestamp(name, when, serial):
    result = cades.verify(data_file("tax", name))
    stamp = result.timestamp
    assert result.unchecked_timestamps == 0
    assert stamp.time == when
    assert stamp.serial_number == serial
    assert stamp.policy == "1.3.6.1.5.5.7.3.8"
    assert stamp.digest_algorithm == asn1.GOST34311
    assert stamp.certificate.owner_name == UKRAINE_TSA


def test_json_sample_has_no_timestamp():
    result = cades.verify(data_file("tax", "state-request.json.signed"))
    assert (result.timestamp, result.unchecked_timestamps) == (None, 0)


@pytest.mark.parametrize(
    ("name", "when", "digest"),
    [
        ("DSTU_CAdES-X_Long-Full.p7s", datetime(2024, 3, 4, 8, 20, 41, tzinfo=UTC), asn1.GOST34311),
        (
            "DSTU-7564_CAdES-X_Long-Full.p7s",
            datetime(2024, 3, 4, 9, 57, 42, tzinfo=UTC),
            cades.KUPYNA_256,
        ),
    ],
)
def test_czo_tokens_with_their_tsa_certificate(name, when, digest):
    result = cades.verify(data_file("czo", name))
    stamp = result.timestamp
    assert result.unchecked_timestamps == 0
    assert (stamp.time, stamp.digest_algorithm) == (when, digest)
    assert stamp.certificate.owner_name == CZO_TSA


# ЦЗО's T, C and X_Long examples: tokens without their TSA's certificate, and the time each
# token states. All six name the TSA certificate that the X_Long-Full examples carry.
UNCHECKED_CZO = {
    "DSTU_CAdES-T.p7s": datetime(2024, 3, 4, 8, 26, 5, tzinfo=UTC),
    "DSTU_CAdES-C.p7s": datetime(2024, 3, 4, 8, 25, 34, tzinfo=UTC),
    "DSTU_CAdES-X_Long.p7s": datetime(2024, 3, 4, 8, 25, 6, tzinfo=UTC),
    "DSTU-7564_CAdES-T.p7s": datetime(2024, 3, 4, 9, 59, 31, tzinfo=UTC),
    "DSTU-7564_CAdES-C.p7s": datetime(2024, 3, 4, 9, 58, 39, tzinfo=UTC),
    "DSTU-7564_CAdES-X_Long.p7s": datetime(2024, 3, 4, 9, 58, 17, tzinfo=UTC),
}


def _czo_tsa(name: str) -> Certificate:
    """The TSA certificate in the X_Long-Full example of ``name``'s family."""
    family = name.split("_CAdES")[0]
    return cades.verify(data_file("czo", f"{family}_CAdES-X_Long-Full.p7s")).timestamp.certificate


@pytest.mark.parametrize("name", UNCHECKED_CZO)
def test_czo_tokens_without_their_tsa_certificate_are_counted(name):
    result = cades.verify(data_file("czo", name))
    assert (result.timestamp, result.unchecked_timestamps) == (None, 1)
    other = cades.verify(data_file("czo", name), tsa_certificates=[sample_tsa_certificate()])
    assert (other.timestamp, other.unchecked_timestamps) == (None, 1)  # not the one it names


@pytest.mark.parametrize("name", UNCHECKED_CZO)
def test_czo_tokens_check_with_their_tsa_certificate_given(name):
    tsa = _czo_tsa(name)
    result = cades.verify(data_file("czo", name), tsa_certificates=[tsa])
    assert (result.timestamp.time, result.unchecked_timestamps) == (UNCHECKED_CZO[name], 0)
    assert result.timestamp.certificate == tsa
    assert timedelta(0) <= result.timestamp.time - result.signing_time < timedelta(minutes=1)
    _, ca, root = czo_chain()
    signed = data_file("czo", name)
    assert cades.verify(signed, tsa_certificates=[tsa], trusted_tsa=[root]).timestamp
    with pytest.raises(SignatureError, match="the TSA's certificate was not issued by a trusted"):
        cades.verify(signed, tsa_certificates=[tsa], trusted_tsa=[ca])
    with pytest.raises(SignatureError, match="the TSA's certificate was not issued by a trusted"):
        unwrap(signed, tsa_certificates=[tsa], trusted_tsa=[ca])


def test_check_timestamp_with_a_tsa_certificate_given():
    name = "DSTU_CAdES-T.p7s"
    signer_info = asn1.ContentInfo.load(data_file("czo", name))["content"]["signer_infos"][0]
    token = signer_info["unsigned_attrs"][0]["values"][0].dump()
    signature = signer_info["signature"].native
    with pytest.raises(TimeStampError, match="certificate is not in the token"):
        cades.check_timestamp(token, signature)
    stamp = cades.check_timestamp(token, signature, tsa_certificates=[_czo_tsa(name)])
    assert stamp.time == UNCHECKED_CZO[name]


@pytest.mark.parametrize("name", ["receipt.xml.signed", "zreport.xml.signed"])
def test_tax_samples_rebuilt_byte_for_byte_with_their_tokens(name):
    content, cert, signature, token = _sample(name)
    signing = cades._Signing(content, cert, lambda _digest: signature)
    url, request = signing.timestamp_request()
    assert url == "http://uakey.com.ua/services/tsp/" == cert.tsp_url
    assert request == tsp.request(asn1.GOST34311, gost34311(signature))
    assert signing.signed_data(timestamp_response(token)) == data_file("tax", name)


def test_check_timestamp_on_a_sample_token():
    _, _, signature, token = _sample("receipt.xml.signed")
    stamp = cades.check_timestamp(token, signature)
    assert stamp == cades.verify(data_file("tax", "receipt.xml.signed")).timestamp
    with pytest.raises(TimeStampError, match=r"^the time-stamp is for other data$"):
        cades.check_timestamp(token, signature[:-1])


# -- signing with a time-stamp -----------------------------------------------------------


def test_sign_with_a_timestamp():
    tsa = LocalTsa(TSA_KEY)
    signed = cades.sign(b"<CHECK/>", SigningKey(KEY, CERT), timestamp=tsa)
    signature = _signature(signed)
    assert tsa.requests == [(CZO_TSA_URL, tsp.request(asn1.GOST34311, gost34311(signature)))]
    result = cades.verify(signed)
    assert result.content == b"<CHECK/>"
    assert result.timestamp == TimeStamp(
        SAMPLE_STAMP_TIME, 1, TEST_TSA_POLICY, asn1.GOST34311, tsa.certificate
    )


def test_sign_async_with_a_timestamp():
    tsa = LocalTsa(TSA_KEY)

    async def post(url, request):
        await asyncio.sleep(0)
        return tsa(url, request)

    signed = asyncio.run(cades.sign_async(b"<ZREP/>", SigningKey(KEY, CERT), timestamp=post))
    assert len(tsa.requests) == 1
    assert cades.verify(signed).timestamp.certificate == tsa.certificate
    unstamped = asyncio.run(cades.sign_async(b"<ZREP/>", SigningKey(KEY, CERT)))
    assert cades.verify(unstamped).timestamp is None


def test_offline_documents_get_no_timestamp():
    signed = cades.sign(b"<CHECK/>", SigningKey(KEY, CERT))
    signer_info = asn1.ContentInfo.load(signed)["content"]["signer_infos"][0]
    assert isinstance(signer_info["unsigned_attrs"], core.Void)
    assert cades.verify(signed).timestamp is None


def test_kupyna_family_signature_gets_a_kupyna_timestamp():
    cert = certificate_for(KEY, "DSTU-7564_sign.cer", valid=LOCAL_TSA_YEARS)
    tsa = LocalTsa(TSA_KEY)
    signed = cades.sign(b"data", SigningKey(KEY, cert), timestamp=tsa)
    expected = tsp.request(cades.KUPYNA_256, kupyna256(_signature(signed)))
    assert tsa.requests == [(cert.tsp_url, expected)]
    assert cades.verify(signed).timestamp.digest_algorithm == cades.KUPYNA_256


def _without_extension(cert: Certificate, oid: str) -> Certificate:
    parsed = asn1.Certificate.load(cert.der)
    tbs = parsed["tbs_certificate"]
    tbs["extensions"] = x509.Extensions(
        [e for e in tbs["extensions"] if e["extn_id"].dotted != oid]
    )
    fields = ("tbs_certificate", "signature_algorithm", "signature_value")
    return Certificate(asn1.Certificate({k: parsed[k] for k in fields}).dump())


def test_no_timestamp_without_a_tsa_in_the_certificate():
    cert = _without_extension(CERT, "1.3.6.1.5.5.7.1.11")
    tsa = LocalTsa(TSA_KEY)
    with pytest.raises(TimeStampError, match="names no time-stamping service"):
        cades.sign(b"x", SigningKey(KEY, cert), timestamp=tsa)
    assert tsa.requests == []


def test_signing_fails_when_the_tsa_refuses():
    with pytest.raises(TimeStampError, match="refused the request: rejection"):
        cades.sign(
            b"x", SigningKey(KEY, CERT), timestamp=lambda *_: timestamp_response(None, "rejection")
        )


def test_signing_checks_the_tsa_token():
    tsa = LocalTsa(TSA_KEY)
    other = timestamp_response(tsa.stamp(asn1.GOST34311, b"another signature"))
    with pytest.raises(TimeStampError, match="for other data"):
        cades.sign(b"x", SigningKey(KEY, CERT), timestamp=lambda *_: other)

    deaf = LocalTsa(TSA_KEY, attach_certificate=False)  # ignores certReq
    with pytest.raises(TimeStampError, match="certificate is not in the token"):
        cades.sign(b"x", SigningKey(KEY, CERT), timestamp=deaf)
    assert len(deaf.requests) == 1


# -- token checks ------------------------------------------------------------------------


def test_token_failures():
    tsa = LocalTsa(TSA_KEY)
    data = b"signature value"
    good_tst = tst_info(asn1.GOST34311, gost34311(data))

    def check(token, **options):
        return cades.check_timestamp(token, data, **options)

    assert check(tsa.token(good_tst)).certificate == tsa.certificate
    with pytest.raises(TimeStampError, match=r"^cannot read the token"):
        check(b"")
    data_info = asn1.ContentInfo({"content_type": asn1.ID_DATA, "content": core.OctetString(b"x")})
    with pytest.raises(TimeStampError, match=r"^the token is not signed data$"):
        check(data_info.dump())
    with pytest.raises(TimeStampError, match="holds no TSTInfo"):
        check(tsa.token(good_tst, content_type=asn1.ID_DATA))
    with pytest.raises(TimeStampError, match="holds no TSTInfo"):
        check(tsa.token(good_tst, econtent=False))
    sha256 = tst_info("2.16.840.1.101.3.4.2.1", b"\x00" * 32)
    with pytest.raises(UnsupportedError, match=r"time-stamp digest algorithm 2.16.840"):
        check(tsa.token(sha256))
    with pytest.raises(TimeStampError, match=r"^the time-stamp is for other data$"):
        check(tsa.token(tst_info(asn1.GOST34311, gost34311(b"other"))))

    no_cert = tsa.token(good_tst, attach_certificate=False)
    with pytest.raises(TimeStampError, match="certificate is not in the token"):
        check(no_cert)
    assert check(no_cert, require_certificate=False) is None
    assert check(tsa.token(good_tst), require_certificate=False) is not None

    impostor = LocalTsa(PrivateKey(DSTU_PB_257, 31337), certificate=tsa.certificate)
    with pytest.raises(TimeStampError, match=r"^the TSA's signature: the signature does not match"):
        check(impostor.token(good_tst))

    not_a_tsa = LocalTsa(TSA_KEY, certificate=certificate_for(TSA_KEY))
    with pytest.raises(TimeStampError, match="not a time-stamping authority"):
        check(
            not_a_tsa.token(
                tst_info(asn1.GOST34311, gost34311(data), when=datetime(2025, 1, 1, tzinfo=UTC))
            )
        )

    for when in (
        datetime(2017, 11, 1, 14, 48, tzinfo=UTC),
        datetime(2022, 11, 1, 14, 50, tzinfo=UTC),
    ):
        with pytest.raises(TimeStampError, match="not valid at the stamped time"):
            check(tsa.token(tst_info(asn1.GOST34311, gost34311(data), when=when)))


def test_malformed_tokens_are_timestamp_errors():
    """What a token holds is parsed late too; it must surface as a TimeStampError."""
    tsa = LocalTsa(TSA_KEY)
    signature = SIGNING.signature
    imprint = gost34311(signature)

    # genTime without a time zone cannot be compared with the certificate's validity
    local_time = tsp_asn1.TSTInfo(
        {
            "version": "v1",
            "policy": TEST_TSA_POLICY,
            "message_imprint": {
                "hash_algorithm": {"algorithm": asn1.GOST34311},
                "hashed_message": imprint,
            },
            "serial_number": 1,
            "gen_time": core.GeneralizedTime.load(b"\x18\x0e20200721073728"),
        }
    ).dump()
    no_zone = r"the token holds no time with a time zone$"
    with pytest.raises(TimeStampError, match="^" + no_zone):
        cades.check_timestamp(tsa.token(local_time), signature)
    with pytest.raises(SignatureError, match="check out: " + no_zone):
        cades.verify(_with_tokens(tsa.token(local_time)))
    # refused where it is read: also in a token whose TSA's certificate is missing
    with pytest.raises(SignatureError, match="check out: " + no_zone):
        cades.verify(_with_tokens(tsa.token(local_time, attach_certificate=False)))

    # a messageDigest attribute holding an INTEGER where the hash should be
    good = tsa.stamp(asn1.GOST34311, signature)
    digest_value = core.OctetString(gost34311(tst_info(asn1.GOST34311, imprint))).dump()
    assert good.count(digest_value) == 1
    bad = good.replace(digest_value, b"\x02" + digest_value[1:])
    with pytest.raises(TimeStampError, match=r"^the TSA's signature: cannot read the signed data"):
        cades.check_timestamp(bad, signature)
    with pytest.raises(SignatureError, match=r"^the signature time-stamp does not check out: "):
        cades.verify(_with_tokens(bad))


# -- time-stamps found by verify() -------------------------------------------------------


def test_verify_rejects_a_timestamp_that_does_not_check_out():
    tsa = LocalTsa(TSA_KEY)
    with pytest.raises(
        SignatureError, match="signature time-stamp does not check out: the time-stamp is for other"
    ):
        cades.verify(_with_tokens(tsa.stamp(asn1.GOST34311, b"something else")))


def test_verify_reports_the_earliest_checked_timestamp():
    signature = SIGNING.signature
    later = LocalTsa(TSA_KEY, when=datetime(2021, 5, 5, tzinfo=UTC))
    earlier = LocalTsa(TSA_KEY, when=datetime(2020, 1, 1, tzinfo=UTC))
    unchecked = earlier.stamp(asn1.GOST34311, signature, attach_certificate=False)
    signed = _with_tokens(
        later.stamp(asn1.GOST34311, signature),
        unchecked,
        earlier.stamp(asn1.GOST34311, signature),
    )
    result = cades.verify(signed)
    assert result.timestamp.time == datetime(2020, 1, 1, tzinfo=UTC)
    assert result.unchecked_timestamps == 1
    alone = cades.verify(_with_tokens(unchecked))
    assert (alone.timestamp, alone.unchecked_timestamps) == (None, 1)
    assert cades.verify(_with_tokens(unchecked, unchecked)).unchecked_timestamps == 2
    given = cades.verify(signed, tsa_certificates=[earlier.certificate])
    assert given.timestamp.time == datetime(2020, 1, 1, tzinfo=UTC)
    assert given.unchecked_timestamps == 0


def test_a_given_tsa_certificate_is_checked_like_an_attached_one():
    not_a_tsa = LocalTsa(TSA_KEY, certificate=certificate_for(TSA_KEY))  # no time-stamping use
    bare = not_a_tsa.stamp(asn1.GOST34311, SIGNING.signature, attach_certificate=False)
    with pytest.raises(SignatureError, match="the token's signer is not a time-stamping authority"):
        cades.verify(_with_tokens(bare), tsa_certificates=[not_a_tsa.certificate])


def test_the_token_carries_the_certificate_that_counts():
    tsa = LocalTsa(TSA_KEY)
    token = tsa.stamp(asn1.GOST34311, SIGNING.signature)  # its certificate attached
    same_key = certificate_for(TSA_KEY)  # the same key identifier, but not for time-stamping
    result = cades.verify(_with_tokens(token), tsa_certificates=[same_key])
    assert result.timestamp.certificate == tsa.certificate


def _bare_token() -> tuple[bytes, Certificate]:
    """A token over SIGNING's signature without its TSA's certificate, and that certificate."""
    tsa = LocalTsa(TSA_KEY)
    return tsa.stamp(asn1.GOST34311, SIGNING.signature, attach_certificate=False), tsa.certificate


def _edited(cert: Certificate, edit) -> Certificate:
    """``cert`` after ``edit(tbs)``. Its key identifier stays, so tokens still name it."""
    return Certificate(edited_certificate(cert.der, edit))


def _outer(cert: Certificate, *, algorithm: bytes | None = None, signature: bytes | None = None):
    """``cert`` with its issuer's signature algorithm or signature value replaced, as DER."""
    parsed = asn1.Certificate.load(cert.der)
    return Certificate(
        cades._seq(
            parsed["tbs_certificate"].dump(),
            algorithm or parsed["signature_algorithm"].dump(),
            signature or parsed["signature_value"].dump(),
        )
    )


NOT_DER = core.Integer(5).dump()
DAMAGED_TSA = {
    "key-identifier": lambda c: _edited(c, lambda tbs: set_extension(tbs, "2.5.29.14", NOT_DER)),
    "key-purposes": lambda c: _edited(c, lambda tbs: set_extension(tbs, "2.5.29.37", NOT_DER)),
    "public-key": lambda c: _edited(c, lambda tbs: set_public_key(tbs, key=off_curve_key())),
    "signature-algorithm": lambda c: _outer(c, algorithm=cades._seq(NOT_DER)),
    "signature": lambda c: _outer(c, signature=cades._der(0x03, b"\x00" + NOT_DER)),
}


@pytest.mark.parametrize("damage", DAMAGED_TSA.values(), ids=DAMAGED_TSA)
def test_a_damaged_tsa_certificate_given_is_a_certificate_error(damage):
    """A TSA certificate passed in is the caller's input, not part of the signed data.

    Each is damaged in a field read only later, so Certificate() itself still takes it. The
    sound certificate listed after it does not hide the damage.
    """
    token, good = _bare_token()
    damaged = damage(good)
    with pytest.raises(CertificateError):
        cades.verify(_with_tokens(token), tsa_certificates=[damaged, good])
    with pytest.raises(CertificateError):
        cades.check_timestamp(token, SIGNING.signature, tsa_certificates=[damaged, good])


def test_given_tsa_certificates_with_other_keys_are_passed_over():
    def ecdsa(tbs):
        tbs["subject_public_key_info"]["algorithm"]["algorithm"] = "1.2.840.10045.2.1"

    token, good = _bare_token()
    other_kind = _edited(good, ecdsa)  # the TSA's key identifier, an ECDSA key
    result = cades.verify(_with_tokens(token), tsa_certificates=[other_kind, good])
    assert result.timestamp.certificate == good
    alone = cades.verify(_with_tokens(token), tsa_certificates=[other_kind])
    assert (alone.timestamp, alone.unchecked_timestamps) == (None, 1)
    assert cades.check_timestamp(token, SIGNING.signature, tsa_certificates=[other_kind, good])


def test_a_given_tsa_certificate_signed_in_another_algorithm_still_stands_in():
    """Its issuer's signature is read only to check who issued it, and only when it is a
    ДСТУ 4145 one. An ECDSA signature is a SEQUENCE, which nothing here reads."""
    token, good = _bare_token()
    ecdsa_signature = cades._seq(core.Integer(1).dump(), core.Integer(2).dump())
    ecdsa_signed = _outer(
        good,
        algorithm=cades._algorithm("1.2.840.10045.4.3.2"),  # ecdsa-with-SHA256
        signature=cades._der(0x03, b"\x00" + ecdsa_signature),
    )
    result = cades.verify(_with_tokens(token), tsa_certificates=[ecdsa_signed])
    assert result.timestamp.certificate == ecdsa_signed


def test_a_token_names_its_tsa_certificate_among_twins():
    """ЦЗО's tokens name their TSA by issuer and serial number, and by hash in the signed
    signingCertificateV2 attribute. Of two given certificates with that issuer and number, the
    hash picks the one that signed, wherever it stands in the list.
    """

    def later(tbs):
        tbs["validity"] = x509.Validity(
            {
                "not_before": x509.Time(name="utc_time", value=datetime(2030, 1, 1, tzinfo=UTC)),
                "not_after": x509.Time(name="utc_time", value=datetime(2032, 1, 1, tzinfo=UTC)),
            }
        )

    name = "DSTU_CAdES-T.p7s"
    signed, tsa = data_file("czo", name), _czo_tsa(name)
    twin = _edited(tsa, later)
    assert (twin.issuer_der, twin.serial_number) == (tsa.issuer_der, tsa.serial_number)
    for given in ([twin, tsa], [tsa, twin]):
        assert cades.verify(signed, tsa_certificates=given).timestamp.certificate == tsa
    with pytest.raises(SignatureError, match=r"signingCertificateV2 names another certificate$"):
        cades.verify(signed, tsa_certificates=[twin])


def test_without_the_attribute_the_first_fitting_certificate_is_taken():
    token, good = _bare_token()  # this token carries no signingCertificateV2
    same_key = certificate_for(TSA_KEY)  # the same key identifier, but not for time-stamping
    assert cades.verify(_with_tokens(token), tsa_certificates=[good, same_key]).timestamp
    with pytest.raises(SignatureError, match="the token's signer is not a time-stamping authority"):
        cades.verify(_with_tokens(token), tsa_certificates=[same_key, good])


def test_check_timestamp_takes_bytes_only():
    _, _, signature, token = _sample("receipt.xml.signed")
    with pytest.raises(TypeError, match=r"^token must be bytes, not str$"):
        cades.check_timestamp("token", signature)
    with pytest.raises(TypeError, match=r"^data must be bytes, not int$"):
        cades.check_timestamp(token, 5)
    assert cades.check_timestamp(bytearray(token), memoryview(signature))


def test_time_stamps_inside_a_token_are_not_followed():
    tsa = LocalTsa(TSA_KEY)
    signature = SIGNING.signature
    junk = cades._der(0xA1, cades.timestamp_attribute(b"\x30\x00"))
    token = tsa.stamp(asn1.GOST34311, signature, unsigned_attrs=junk)
    assert cades.verify(_with_tokens(token)).timestamp is not None
