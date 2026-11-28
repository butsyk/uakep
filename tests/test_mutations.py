"""Layer 13: damaged input fails cleanly.

Each sample is damaged at random a few hundred times: a bit flipped, a byte replaced, bytes
cut out, the end cut off. Whatever comes out, uakep must answer in time, and with a result or
one of the errors it documents: nothing else may escape.

* Signed data: verify() gives a result, a SignatureError or an UnsupportedError, with or
  without trusted CA certificates.
* Certificates: Certificate.load() and every field give a value, a CertificateError or an
  UnsupportedError.
* Key files: load_key() gives a key, a KeyFileError or an UnsupportedError, and a
  CertificateError only for the certificate passed to it.
* What a time-stamping service answers: sign() gives signed data, a TimeStampError or an
  UnsupportedError.

The damage is drawn from a fixed seed, so a failure can be replayed; UAKEP_MUTATION_ROUNDS sets
how many per sample.
"""

import os
import random

import pytest

from uakep import (
    Certificate,
    CertificateError,
    KeyFileError,
    SignatureError,
    TimeStampError,
    UnsupportedError,
    asn1,
    cades,
    load_key,
    tsp,
    verify,
)
from uakep.curve import DSTU_PB_257
from uakep.dstu4145 import PrivateKey
from uakep.gost28147 import GOST28147
from uakep.gost34311 import gost34311, key6_kdf
from uakep.keystore import private_keys_from_pkcs8, read_key_file

from .conftest import (
    CERTIFICATE_FIELDS,
    LOCAL_TSA_YEARS,
    LocalTsa,
    certificate_for,
    czo_chain,
    data_file,
    sample_tsa_certificate,
    time_limit,
    timestamp_response,
)
from .test_containers import KEY, _encrypted_key, _pkcs8, sample_jks, sample_pfx
from .test_keystore import _make_key6

ROUNDS = int(os.environ.get("UAKEP_MUTATION_ROUNDS", "250"))
SAMPLES = [
    ("tax", "receipt.xml.signed"),
    ("tax", "zreport.xml.signed"),
    ("tax", "state-request.json.signed"),
    ("czo", "DSTU_CAdES-X_Long-Full.p7s"),
    ("czo", "DSTU-7564_CAdES-X_Long-Full.p7s"),
]


def _damage(data: bytes, at: int, rng: random.Random) -> tuple[str, bytes]:
    damaged = bytearray(data)
    kind = rng.choice(("flip", "replace", "cut", "truncate"))
    if kind == "flip":
        damaged[at] ^= 1 << rng.randrange(8)
    elif kind == "replace":
        damaged[at] = rng.randrange(256)
    elif kind == "cut":
        del damaged[at : at + rng.randrange(1, 4)]
    else:
        del damaged[at:]
    return kind, bytes(damaged)


def _options(which: str | None) -> dict:
    """verify()'s keyword arguments for a damage run: none, ЦЗО's trusted CA and root, or the
    TSA certificate a token lacks (from the X_Long-Full example) with the root that issued it.
    """
    if which is None:
        return {}
    _, ca, root = czo_chain()
    if which == "trusted":
        return {"trusted": [ca], "trusted_tsa": [root]}
    tsa = verify(data_file("czo", "DSTU_CAdES-X_Long-Full.p7s")).timestamp.certificate
    return {"tsa_certificates": [tsa], "trusted_tsa": [root]}


@pytest.mark.parametrize(
    ("folder", "name", "which"),
    [
        *((folder, name, None) for folder, name in SAMPLES),
        # The signer's and the TSA's certificates are read and checked against CAs too.
        ("czo", "DSTU_CAdES-X_Long-Full.p7s", "trusted"),
        ("czo", "DSTU-7564_CAdES-X_Long-Full.p7s", "trusted"),
        # The token's TSA certificate comes from tsa_certificates.
        ("czo", "DSTU_CAdES-T.p7s", "tsa_certificates"),
    ],
)
def test_damaged_samples_fail_cleanly(folder, name, which):
    good = data_file(folder, name)
    lists = _options(which)
    rng = random.Random(f"{name} {which}" if which else name)
    # Leave the document itself alone: damage there only changes its hash.
    document = verify(good, **lists).content
    start = good.index(document)
    places = [*range(start), *range(start + len(document), len(good))]
    verified = refused = 0
    for round_number in range(ROUNDS):
        at = rng.choice(places)
        kind, damaged = _damage(good, at, rng)
        try:
            with time_limit(10):
                verify(damaged, **lists)
            verified += 1
        except (SignatureError, UnsupportedError):
            refused += 1
        except BaseException as exc:
            where = f"{name}, round {round_number}, {kind} at byte {at}"
            pytest.fail(f"{where}: {type(exc).__name__}: {exc}")
    # Damage is refused almost always; what still verifies sits in parts nothing signs.
    assert refused > verified, (refused, verified)


def _rounds(good: bytes, seed: str):
    """(where, damaged bytes) for each round, drawn from ``seed``."""
    rng = random.Random(seed)
    for round_number in range(ROUNDS):
        at = rng.randrange(len(good))
        kind, damaged = _damage(good, at, rng)
        yield f"{seed}, round {round_number}, {kind} at byte {at}", damaged


CERTIFICATES = {
    "ЦЗО signer": lambda: data_file("czo", "DSTU_sign.cer"),
    "ЦЗО Купина signer": lambda: Certificate.load(data_file("czo", "DSTU-7564_sign.cer")).der,
    "tax TSA, its curve spelled out": lambda: sample_tsa_certificate().der,
}


def _unreadable_fields(der: bytes) -> list[str]:
    """The fields that raise a documented error; ["all"] when no certificate can be made."""
    try:
        cert = Certificate.load(der)
    except CertificateError:
        return ["all"]
    unreadable = []
    for name in CERTIFICATE_FIELDS:
        try:
            getattr(cert, name)
        except (CertificateError, UnsupportedError):
            unreadable.append(name)
    repr(cert)
    return unreadable


@pytest.mark.parametrize("name", CERTIFICATES)
def test_damaged_certificates_fail_cleanly(name):
    good = CERTIFICATES[name]()
    assert _unreadable_fields(good) == []
    whole = refused = 0
    for where, damaged in _rounds(good, name):
        try:
            with time_limit(10):
                unreadable = _unreadable_fields(damaged)
        except BaseException as exc:
            pytest.fail(f"{where}: {type(exc).__name__}: {exc}")
        if unreadable:
            refused += 1
        else:
            whole += 1
    # Nothing here checks the issuer's signature, so damage to names and dates goes unseen.
    assert refused > whole, (refused, whole)


@pytest.fixture(scope="module")
def key_files() -> dict[str, tuple[bytes, str, Certificate | None]]:
    """name -> (key file, password, certificate to pass). Each loads while it is undamaged."""
    # The PKCS#8 inside dstu-engine's Key-6.dat: two keys, the second in IIT attributes.
    store = asn1.IitStore.load(data_file("dstu-engine", "Key-6.dat"))
    body = store["data"].native
    pad = store["header"]["params"]["pad"].native
    plain = GOST28147(key6_kdf(b"tect4")).decrypt_ecb(body + pad)[: len(body)]
    first, _second = private_keys_from_pkcs8(plain)
    jks = data_file("dstu-engine", "key.jks")
    jks_key = read_key_file(jks, "qwerty")[0][0]
    return {
        "PKCS#12": (sample_pfx(), "pw", None),
        "Java KeyStore": (sample_jks(), "pw", None),
        "dstu-engine key.jks": (jks, "qwerty", certificate_for(jks_key)),
        "Key-6.dat": (_make_key6(plain, b"pw", gost34311), "pw", certificate_for(first)),
        "PKCS#8 with IIT attributes": (plain, "", certificate_for(first)),
        "PKCS#8 encrypted with PBES2": (_encrypted_key(b"pw"), "pw", certificate_for(KEY)),
    }


@pytest.mark.parametrize(
    "name",
    [
        "PKCS#12",
        "Java KeyStore",
        "dstu-engine key.jks",
        "Key-6.dat",
        "PKCS#8 with IIT attributes",
        "PKCS#8 encrypted with PBES2",
    ],
)
def test_damaged_key_files_fail_cleanly(name, key_files, monkeypatch):
    # One hash stands in for Key-6.dat's 10 000: the container logic is what is tested.
    monkeypatch.setattr("uakep.keystore.key6_kdf", gost34311)
    good, password, certificate = key_files[name]
    assert load_key(good, password, certificate)
    loaded = refused = 0
    for where, damaged in _rounds(good, name):
        try:
            with time_limit(10):
                load_key(damaged, password, certificate)
            loaded += 1
        except (KeyFileError, UnsupportedError):
            refused += 1
        except BaseException as exc:
            pytest.fail(f"{where}: {type(exc).__name__}: {exc}")
    assert refused > loaded, (refused, loaded)


def test_damaged_certificate_argument_fails_cleanly():
    """The certificate passed to load_key() may be damaged too; that is a CertificateError."""
    good = certificate_for(KEY).der
    assert load_key(_pkcs8(), "", certificate=good)
    loaded = refused = 0
    for where, damaged in _rounds(good, "certificate argument"):
        try:
            with time_limit(10):
                load_key(_pkcs8(), "", certificate=damaged)
            loaded += 1
        except (CertificateError, KeyFileError, UnsupportedError):
            refused += 1
        except BaseException as exc:
            pytest.fail(f"{where}: {type(exc).__name__}: {exc}")
    assert refused > loaded, (refused, loaded)


def _local_tsa_token():
    """(token, what reads a response): a local TSA's token, read the way sign() reads it."""
    signing = cades._Signing(b"<CHECK/>", certificate_for(KEY, valid=LOCAL_TSA_YEARS), KEY.sign)
    tsa = LocalTsa(PrivateKey(DSTU_PB_257, 0x75A))
    return tsp.token_from_response(tsa(*signing.timestamp_request())), signing.signed_data


def _tax_token():
    """(token, what reads a response): the tax receipt's own token, checked on its own."""
    signer_info = asn1.ContentInfo.load(data_file("tax", "receipt.xml.signed"))["content"][
        "signer_infos"
    ][0]
    signature = signer_info["signature"].native

    def read(response: bytes):
        return cades.check_timestamp(tsp.token_from_response(response), signature)

    return signer_info["unsigned_attrs"][0]["values"][0].dump(), read


TSA_TOKENS = {"a local TSA": _local_tsa_token, "the tax receipt's token": _tax_token}


@pytest.mark.parametrize("name", TSA_TOKENS)
def test_damaged_tsa_responses_fail_cleanly(name):
    """The answer comes over the network, from a server uakep does not run."""
    token, read = TSA_TOKENS[name]()
    good = timestamp_response(token)
    assert read(good)
    taken = refused = 0
    for where, damaged in _rounds(good, name):
        try:
            with time_limit(10):
                read(damaged)
            taken += 1
        except (TimeStampError, UnsupportedError):
            refused += 1
        except BaseException as exc:
            pytest.fail(f"{where}: {type(exc).__name__}: {exc}")
    # The local TSA's token does not name its certificate by hash, so damage there goes unseen.
    assert refused > taken, (refused, taken)
