"""Layer 10: PKCS#12 (.pfx), Java KeyStore (.jks), PBES2 PKCS#8, and load_key().

Ground truth (dstu-engine's test files):
* Key-6.pfx: each key bag's localKeyId, written by the CA software, is the ГОСТ 34.311 hash of
  the public key of the key inside it;
* key.jks: its chain holds the owner's CA-issued certificate, which must match the second key
  (the one stored bit-reversed in IIT attributes).
Synthetic containers below use one PBKDF2 iteration, so the error paths stay fast.
"""

import hashlib
import struct

import pytest
from asn1crypto import core
from asn1crypto import keys as other_keys

from uakep import asn1, cades, keystore
from uakep.asn1 import UnsupportedError
from uakep.cades import SigningKey
from uakep.certificate import Certificate, CertificateError
from uakep.curve import DSTU_PB_257, DSTU_PB_431
from uakep.dstu4145 import PrivateKey
from uakep.gost28147 import GOST28147
from uakep.gost34311 import pbkdf2
from uakep.keystore import (
    KeyFileError,
    WrongPasswordError,
    key_identifier,
    load_key,
    read_jks,
    read_key_file,
    read_pfx,
)

from .conftest import (
    certificate_for,
    data_file,
    edited_certificate,
    off_curve_key,
    set_extension,
    set_public_key,
    time_limit,
)

PFX = data_file("dstu-engine", "Key-6.pfx")
JKS = data_file("dstu-engine", "key.jks")
KEY6 = data_file("dstu-engine", "Key-6.dat")


@pytest.fixture(scope="module")
def pfx_contents():
    return read_pfx(PFX, "testplat2021")


@pytest.fixture(scope="module")
def jks_contents():
    return read_jks(JKS, "qwerty")


def _local_key_ids(pfx: bytes) -> list[bytes]:
    outer = asn1.Pfx.load(pfx)
    safes = asn1.AuthenticatedSafe.load(
        outer["auth_safe"]["content"].parse(core.OctetString).native
    )
    bags = asn1.SafeContents.load(safes[0]["content"].parse(core.OctetString).native)
    return [
        next(
            a["values"][0].contents
            for a in bag["bag_attributes"]
            if a["type"].dotted == "1.2.840.113549.1.9.21"
        )
        for bag in bags
    ]


def test_pfx_keys_match_their_local_key_ids(pfx_contents):
    keys, certs = pfx_contents
    assert [k.curve for k in keys] == [DSTU_PB_257, DSTU_PB_431]
    assert certs == []
    assert [key_identifier(k) for k in keys] == _local_key_ids(PFX)


def test_pfx_wrong_password():
    with pytest.raises(WrongPasswordError):
        read_pfx(PFX, "testplat2022")


def test_jks_owner_certificate_matches_the_second_key(jks_contents):
    keys, certs = jks_contents
    assert [k.curve for k in keys] == [DSTU_PB_257, DSTU_PB_431]
    owners = [Certificate(c) for c in certs]
    assert [c.owner_name for c in owners] == [
        "Центральний засвідчувальний орган",
        "КНЕДП - ІДД ДПС",
        "Нестеренко Володимир Борисович (Тест)",
    ]
    owner = owners[2]
    assert owner.key_usage == {"key_agreement"}
    assert owner.public_key == keys[1].public_key()
    assert owner.subject_key_identifier == key_identifier(keys[1])


def test_jks_wrong_password():
    with pytest.raises(WrongPasswordError):
        read_jks(JKS, "123456")  # the store password, not the key's


def test_jks_has_no_signing_certificate():
    with pytest.raises(KeyFileError, match="no signing certificate"):
        load_key(JKS, "qwerty")
    encryption_cert = Certificate(read_jks(JKS, "qwerty")[1][2])
    with pytest.raises(KeyFileError, match="not for signing"):
        load_key(JKS, "qwerty", certificate=encryption_cert)


def test_read_key_file_recognises_formats(jks_contents):
    assert [k.d for k in read_key_file(JKS, "qwerty")[0]] == [k.d for k in jks_contents[0]]
    assert len(read_key_file(KEY6, "tect4")[0]) == 2  # PKCS#12 detection: test_pfx_bag_kinds


# -- load_key ------------------------------------------------------------------------------


def test_load_key_from_key6_with_its_certificate():
    first = read_key_file(KEY6, "tect4")[0][0]
    cert = certificate_for(first)
    key = load_key(KEY6, "tect4", certificate=cert)
    assert isinstance(key, SigningKey)
    assert key.private_key.d == first.d and key.certificate == cert


def test_load_key_accepts_paths_and_bytes(tmp_path):
    cert = certificate_for(KEY)
    (tmp_path / "key.p8").write_bytes(_pkcs8())
    (tmp_path / "signer.cer").write_bytes(cert.der)
    for source in (tmp_path / "key.p8", str(tmp_path / "key.p8"), _pkcs8()):
        for certificate in (cert, cert.der, tmp_path / "signer.cer", str(tmp_path / "signer.cer")):
            key = load_key(source, "unused", certificate=certificate)
            assert key.private_key.d == KEY.d and key.certificate == cert


@pytest.mark.parametrize("password", [None, 5, ["tect4"]])
def test_load_key_password_must_be_text_or_bytes(password):
    """None used to escape as an AttributeError, or be blamed on the key file."""
    message = rf"^password must be str or bytes, not {type(password).__name__}$"
    for key_file in (KEY6, PFX, JKS, _pkcs8()):
        with pytest.raises(TypeError, match=message):
            load_key(key_file, password, certificate=certificate_for(KEY))


def test_key_file_contents_must_be_bytes():
    with pytest.raises(TypeError, match=r"^key_file must be bytes, not str$"):
        read_key_file("Key-6.dat", "tect4")  # load_key() takes a str for a path
    cert = certificate_for(KEY)
    for kind in (bytes, bytearray):
        assert load_key(kind(_pkcs8()), kind(b"unused"), certificate=cert).certificate == cert
    assert read_key_file(memoryview(_pkcs8()), "unused")[0][0].d == KEY.d


def test_load_key_certificate_for_another_key():
    stranger = certificate_for(PrivateKey(DSTU_PB_257, 31337))
    with pytest.raises(KeyFileError, match="no key in the key file matches"):
        load_key(KEY6, "tect4", certificate=stranger)


def test_load_key_without_certificate_for_key6():
    with pytest.raises(KeyFileError, match="no signing certificate"):
        load_key(KEY6, "tect4")


# -- synthetic containers --------------------------------------------------------------------

KEY = PrivateKey(DSTU_PB_257, 0x1234567890ABCDEF)
NAMED_257 = asn1.CurveSpec(name="named", value="1.2.804.2.1.1.1.1.3.1.1.2.6")


def _pkcs8(key: PrivateKey = KEY) -> bytes:
    return asn1.DstuPrivateKey(
        {
            "version": 0,
            "algorithm": {"algorithm": asn1.DSTU4145_LE, "parameters": {"curve": NAMED_257}},
            "private_key": key.d.to_bytes(32, "little"),
        }
    ).dump()


SALT = b"\x11" * 32


def _cipher(password: bytes) -> GOST28147:
    """The cipher a password opens in the synthetic containers: one PBKDF2 round over SALT."""
    return GOST28147(pbkdf2(password, SALT, 1))


def _pbes2(
    password: bytes,
    plain: bytes,
    *,
    prf: str | None = asn1.GOST34311_HMAC,
    cipher: str = asn1.GOST28147_CFB,
    kdf: str = asn1.PBKDF2,
    scheme: str = asn1.PBES2,
    iv: bytes = b"\x22" * 8,
    iterations: int = 1,
):
    """(algorithm, encrypted). ``iterations`` is the count written down; one round is run."""
    encrypted = _cipher(password).encrypt_cfb(iv, plain)
    kdf_params = {"salt": SALT, "iteration_count": iterations}
    if prf is not None:
        kdf_params["prf"] = {"algorithm": prf, "parameters": core.Null()}
    params = asn1.Pbes2Params(
        {
            "key_derivation_func": {"algorithm": kdf, "parameters": asn1.Pbkdf2Params(kdf_params)},
            "encryption_scheme": {
                "algorithm": cipher,
                "parameters": asn1.Gost28147Params({"iv": iv}),
            },
        }
    )
    algorithm = asn1.AlgorithmIdentifier({"algorithm": scheme, "parameters": params})
    return algorithm, encrypted


def _encrypted_key(password: bytes, **kwargs) -> bytes:
    algorithm, encrypted = _pbes2(password, _pkcs8(), **kwargs)
    return asn1.EncryptedPrivateKeyInfo(
        {"encryption_algorithm": algorithm, "encrypted_data": encrypted}
    ).dump()


def test_pbes2_pkcs8_key_file():
    (key,) = read_key_file(_encrypted_key(b"secret"), "secret")[0]
    assert key.d == KEY.d
    with pytest.raises(WrongPasswordError):
        read_key_file(_encrypted_key(b"secret"), "Secret")


def test_pbes2_non_ascii_passwords_try_utf8_first():
    for encoding in ("utf-8", "cp1251"):
        (key,) = read_key_file(_encrypted_key("Пароль".encode(encoding)), "Пароль")[0]
        assert key.d == KEY.d


@pytest.mark.parametrize(
    "kwargs",
    [
        {"prf": None},  # PBKDF2's default HMAC-SHA1
        {"prf": "1.2.804.2.1.1.1.1.2.2.4"},  # Купина MAC: Kalyna containers
        {"cipher": "1.2.804.2.1.1.1.1.1.3.5.2"},  # Kalyna CBC
        {"kdf": "1.2.840.113549.1.5.3"},
    ],
    ids=["sha1-prf", "kupyna-prf", "kalyna", "other-kdf"],
)
def test_pbes2_unsupported_profiles(kwargs):
    with pytest.raises(UnsupportedError):
        read_key_file(_encrypted_key(b"pw", **kwargs), "pw")


def test_pbes2_iteration_count_has_a_limit(monkeypatch):
    """The count comes from the file. The files CAs issue ask for 10 000; a crafted one could
    ask for days of work. More than the limit is refused before any work is done."""
    asked = []

    def one_round(password, salt, iterations):
        asked.append(iterations)
        return pbkdf2(password, salt, 1)  # what the synthetic containers are made with

    monkeypatch.setattr("uakep.keystore.pbkdf2", one_round)
    most = keystore.MAX_PBKDF2_ITERATIONS
    assert most == 100_000
    (key,) = read_key_file(_encrypted_key(b"pw", iterations=most), "pw")[0]
    assert key.d == KEY.d and asked == [most]
    for count in (most + 1, 2**31):
        with pytest.raises(UnsupportedError, match=rf"asks for {count} PBKDF2 iterations, more"):
            read_key_file(_encrypted_key(b"pw", iterations=count), "pw")
    assert asked == [most]


@pytest.mark.parametrize("count", [0, -1])
def test_pbes2_iteration_count_must_be_positive(count):
    """Such a count used to be taken as 1."""
    asks = rf"^the key file asks for {count} PBKDF2 iterations$"
    with pytest.raises(KeyFileError, match=asks) as raised:
        read_key_file(_encrypted_key(b"pw", iterations=count), "pw")
    assert not isinstance(raised.value, WrongPasswordError)


def test_pfx_with_a_huge_iteration_count_is_refused_in_time():
    """Not patched: 2^31 rounds would take days."""
    certificates = _encrypted_safe([_cert_bag(certificate_for(KEY))], iterations=2**31)
    pfx = _pfx([_data_safe([_bag(asn1.KEY_BAG, _pkcs8())]), certificates])
    with time_limit(5), pytest.raises(UnsupportedError, match="PBKDF2 iterations"):
        load_key(pfx, "pw")


def test_pbkdf2_iterations_have_a_limit_for_the_whole_file(monkeypatch):
    """One limit for each key is not enough: a megabyte holds 7 000 encrypted keys. So all the
    iterations one file asks for are counted, wrong forms of the password too, and the file
    is refused before the count passes the limit."""
    asked = []

    def one_round(password, salt, iterations):
        asked.append(iterations)
        return pbkdf2(password, salt, 1)  # what the synthetic containers are made with

    monkeypatch.setattr("uakep.keystore.pbkdf2", one_round)
    each, in_all = keystore.MAX_PBKDF2_ITERATIONS, keystore.MAX_PBKDF2_ITERATIONS_IN_ALL
    assert in_all == 1_000_000 == 10 * each
    too_much = r"asks for more than 1000000 PBKDF2 iterations in all$"

    def keys_asking(counts, password=b"pw"):
        return _data_safe(
            [
                _bag(asn1.SHROUDED_KEY_BAG, _shrouded(_pkcs8(), password, iterations=count))
                for count in counts
            ]
        )

    ten = _pfx([keys_asking([each] * 10)])  # exactly the limit
    assert len(read_pfx(ten, "pw")[0]) == 10 and sum(asked) == in_all
    assert len(read_pfx(ten, "pw")[0]) == 10  # each file has its own allowance

    asked.clear()
    with pytest.raises(UnsupportedError, match=too_much):
        read_pfx(_pfx([keys_asking([each] * 10 + [1])]), "pw")
    assert sum(asked) == in_all  # the eleventh was refused before its work

    asked.clear()  # a key in a safe inside a safe counts too
    inner = cades._seq(_bag(asn1.SHROUDED_KEY_BAG, _shrouded(_pkcs8(), iterations=1)))
    nested = _data_safe([_bag(asn1.SAFE_CONTENTS_BAG, inner)])
    with pytest.raises(UnsupportedError, match=too_much):
        read_pfx(_pfx([keys_asking([each] * 10), nested]), "pw")
    assert sum(asked) == in_all

    asked.clear()  # the safe with the certificates counts like a key
    certificates = _encrypted_safe([_cert_bag(certificate_for(KEY))], iterations=1)
    with pytest.raises(UnsupportedError, match=too_much):
        read_pfx(_pfx([keys_asking([each] * 10), certificates]), "pw")
    assert sum(asked) == in_all

    asked.clear()  # a password tried in two forms asks twice
    cyrillic = "Пароль".encode("cp1251")
    assert len(read_pfx(_pfx([keys_asking([each] * 5, cyrillic)]), "Пароль")[0]) == 5
    assert asked == [each] * 10
    with pytest.raises(UnsupportedError, match=too_much):
        read_pfx(_pfx([keys_asking([each] * 6, cyrillic)]), "Пароль")


def test_pbes2_other_scheme():
    data = _encrypted_key(b"pw", scheme="1.2.840.113549.1.5.3")
    with pytest.raises(KeyFileError):  # not recognised as PBES2 at all
        read_key_file(data, "pw")
    algorithm, encrypted = _pbes2(b"pw", _pkcs8(), scheme="1.2.840.113549.1.5.3")
    from uakep.keystore import _pbes2_decrypt

    with pytest.raises(UnsupportedError):
        _pbes2_decrypt(algorithm, encrypted, b"pw", keystore._Work())


def test_unencrypted_pkcs8_key_file():
    assert read_key_file(_pkcs8(), "ignored")[0][0].d == KEY.d


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"garbage",
        b"\x30\x03\x01\x01\xff",
        b"\x30\x05\x30\x03\x06\x01\x2a",
        b"\x30\x04\x30\x02\x06\x05",  # the first element's OID is cut off
        b"\x30\x00",
        b"\x30\x02\x30\x00",
        b"\x30\x05\x30\x03\x02\x01\x05",  # the first element starts with no OID
    ],
)
def test_unknown_key_files(data):
    with pytest.raises(KeyFileError):
        read_key_file(data, "pw")


_PBES2_OID = core.ObjectIdentifier(asn1.PBES2).dump()


@pytest.mark.parametrize(
    "data",
    [
        cades._seq(cades._seq(_PBES2_OID, core.Null().dump()), core.OctetString(b"x").dump()),
        cades._seq(cades._seq(_PBES2_OID), core.OctetString(b"x").dump()),
        cades._seq(_pbes2(b"pw", _pkcs8())[0].dump(), core.Integer(5).dump()),
    ],
    ids=["null-parameters", "no-parameters", "integer-for-the-key"],
)
def test_pbes2_damaged_key_files(data):
    with pytest.raises(KeyFileError) as raised:
        read_key_file(data, "pw")
    assert not isinstance(raised.value, WrongPasswordError)  # damage, not a password problem


def _oid(oid: str) -> bytes:
    return core.ObjectIdentifier(oid).dump()


def _bag(bag_id: str, value: bytes) -> bytes:
    """SafeBag: bagId, [0] EXPLICIT bagValue."""
    return cades._seq(_oid(bag_id), cades._der(0xA0, value))


def _content_info(content_type: str, content: bytes) -> bytes:
    return cades._seq(_oid(content_type), cades._der(0xA0, content))


def _data_safe(bags: list[bytes]) -> bytes:
    return _content_info(asn1.ID_DATA, core.OctetString(cades._seq(*bags)).dump())


def _encrypted_safe(bags: list[bytes], password: bytes = b"pw", **pbes2) -> bytes:
    """A safe whose bags are encrypted, as PKCS#12 files keep their certificates."""
    algorithm, encrypted = _pbes2(password, cades._seq(*bags), **pbes2)
    encrypted_data = cades._seq(
        core.Integer(0).dump(),
        cades._seq(_oid(asn1.ID_DATA), algorithm.dump(), cades._der(0x80, encrypted)),
    )
    return _content_info(asn1.ID_ENCRYPTED_DATA, encrypted_data)


def _pfx(safes: list[bytes]) -> bytes:
    auth_safe = core.OctetString(cades._seq(*safes)).dump()
    return cades._seq(core.Integer(3).dump(), _content_info(asn1.ID_DATA, auth_safe))


def test_pfx_bag_kinds():
    cert = certificate_for(KEY)
    cert_bag = asn1.CertBag({"cert_id": asn1.X509_CERTIFICATE, "cert_value": cert.der}).dump()
    sdsi_bag = asn1.CertBag({"cert_id": "1.2.840.113549.1.9.22.2", "cert_value": b"sdsi"}).dump()
    nested = cades._seq(_bag(asn1.KEY_BAG, _pkcs8(PrivateKey(DSTU_PB_257, 77))))
    encrypted_safe = _encrypted_safe([_bag(asn1.CERT_BAG, cert_bag)])
    pfx = _pfx(
        [
            _data_safe(
                [
                    _bag(asn1.SHROUDED_KEY_BAG, _encrypted_key(b"pw")),
                    _bag(asn1.KEY_BAG, _pkcs8(PrivateKey(DSTU_PB_257, 55))),
                    _bag(asn1.CERT_BAG, sdsi_bag),
                    _bag(asn1.SAFE_CONTENTS_BAG, nested),
                    _bag("1.2.840.113549.1.12.10.1.5", core.OctetString(b"secret").dump()),
                ]
            ),
            encrypted_safe,
            _content_info("1.2.840.113549.1.7.3", core.OctetString(b"x").dump()),  # skipped
        ]
    )
    keys, certs = read_pfx(pfx, "pw")
    assert [k.d for k in keys] == [KEY.d, 55, 77]
    assert certs == [cert.der]
    key = load_key(pfx, "pw")
    assert key.private_key.d == KEY.d and key.certificate == cert
    with pytest.raises(WrongPasswordError):
        read_pfx(_pfx([encrypted_safe]), "px")


def test_pfx_damaged():
    no_content = cades._seq(core.Integer(3).dump(), cades._seq(_oid(asn1.ID_DATA)))
    with pytest.raises(KeyFileError):
        read_pfx(no_content, "pw")


def test_pfx_safe_opens_when_the_first_password_form_decrypts_to_0x30():
    """Noise from a wrong form of the password starts with 0x30, as DER does, 1 time in 256.

    The safe is encrypted under the Windows-1251 form of the password. Its IV is picked so that
    the UTF-8 form, tried first, decrypts to noise starting with 0x30. The right form must
    still be tried.
    """
    right, first = _cipher("Пароль".encode("cp1251")), _cipher("Пароль".encode())
    iv = next(
        iv
        for iv in (n.to_bytes(8, "little") for n in range(10_000))
        if right.encrypt_block(iv)[0] == first.encrypt_block(iv)[0]
    )
    cert = certificate_for(KEY)
    pfx = _pfx(
        [
            _data_safe([_bag(asn1.KEY_BAG, _pkcs8())]),
            _encrypted_safe([_cert_bag(cert)], "Пароль".encode("cp1251"), iv=iv),
        ]
    )
    assert load_key(pfx, "Пароль").certificate == cert


def test_pfx_safe_opens_when_the_first_password_form_decrypts_to_an_empty_safe():
    """Noise from a wrong form of the password starts with 30 00 one time in 65 536, and that
    reads as a safe with no bags.

    The safe is encrypted under the Windows-1251 form of the password. Its IV is picked so that
    the UTF-8 form, tried first, decrypts to such noise. The right form must still be tried,
    or the file seems to hold no certificate.
    """
    cert = certificate_for(KEY)
    bags = cades._seq(_cert_bag(cert))
    right, first = _cipher("Пароль".encode("cp1251")), _cipher("Пароль".encode())

    def gives_an_empty_safe(iv: bytes) -> bool:
        ours, theirs = right.encrypt_block(iv), first.encrypt_block(iv)
        return ours[0] == theirs[0] and ours[1] ^ theirs[1] == bags[1]

    iv = next(filter(gives_an_empty_safe, (n.to_bytes(8, "little") for n in range(2_000_000))))
    noise = first.decrypt_cfb(iv, right.encrypt_cfb(iv, bags))
    assert noise[:2] == b"\x30\x00" and len(asn1.SafeContents.load(noise)) == 0
    pfx = _pfx(
        [
            _data_safe([_bag(asn1.KEY_BAG, _pkcs8())]),
            _encrypted_safe([_cert_bag(cert)], "Пароль".encode("cp1251"), iv=iv),
        ]
    )
    assert load_key(pfx, "Пароль").certificate == cert


@pytest.mark.parametrize("password", ["pw", "Пароль"])
def test_pfx_with_a_safe_that_holds_no_bags_loads(password):
    """A safe that truly holds nothing is not a wrong password, in whichever form it opens."""
    for encoding in ("utf-8", "cp1251"):
        empty = _encrypted_safe([], password.encode(encoding))
        keys, certs = read_pfx(_pfx([_data_safe([_bag(asn1.KEY_BAG, _pkcs8())]), empty]), password)
        assert [key.d for key in keys] == [KEY.d] and certs == []


def test_pfx_safe_that_decrypts_to_no_bags_is_a_password_error():
    """A safe counts as decrypted only once its bags read, not when it merely starts as DER.

    Noise can look like this one: a SEQUENCE holding an INTEGER. A wrong password whose noise
    started with 0x30 used to give a plain KeyFileError, not a WrongPasswordError.
    """
    noise = _encrypted_safe([core.Integer(5).dump()])
    pfx = _pfx([_data_safe([_bag(asn1.KEY_BAG, _pkcs8())]), noise])
    with pytest.raises(WrongPasswordError):
        read_pfx(pfx, "pw")


def test_pfx_safe_in_a_cipher_uakep_lacks():
    """A cipher uakep does not have is UnsupportedError, never taken for a wrong password."""
    kalyna = _encrypted_safe([_cert_bag(certificate_for(KEY))], cipher="1.2.804.2.1.1.1.1.1.3.5.2")
    with pytest.raises(UnsupportedError, match="cipher"):
        read_pfx(_pfx([_data_safe([_bag(asn1.KEY_BAG, _pkcs8())]), kalyna]), "pw")


# -- Java KeyStore -------------------------------------------------------------------------


def _jks(entries: bytes, count: int, *, magic=b"\xfe\xed\xfe\xed", version=2) -> bytes:
    return magic + struct.pack(">II", version, count) + entries + b"\x00" * 20


def _utf(text: str) -> bytes:
    raw = text.encode()
    return struct.pack(">H", len(raw)) + raw


def _protect(plain: bytes, password: str, oid: str = asn1.JKS_KEY_PROTECTOR) -> bytes:
    pw = password.encode("utf-16-be")
    iv = b"\x07" * 20
    stream, block = bytearray(), iv
    while len(stream) < len(plain):
        block = hashlib.sha1(pw + block).digest()
        stream += block
    body = bytes(a ^ b for a, b in zip(plain, stream, strict=False))
    blob = iv + body + hashlib.sha1(pw + plain).digest()
    return asn1.EncryptedPrivateKeyInfo(
        {
            "encryption_algorithm": {"algorithm": oid, "parameters": core.Null()},
            "encrypted_data": blob,
        }
    ).dump()


def _key_entry(protected: bytes, certs: list[bytes], cert_type: str = "X.509") -> bytes:
    chain = b"".join(_utf(cert_type) + struct.pack(">I", len(c)) + c for c in certs)
    return (
        struct.pack(">I", 1) + _utf("alias") + b"\x00" * 8
        + struct.pack(">I", len(protected)) + protected + struct.pack(">I", len(certs)) + chain
    )  # fmt: skip


def test_jks_synthetic_store_and_prefix():
    cert = certificate_for(KEY)
    trusted = (
        struct.pack(">I", 2)
        + _utf("ca")
        + b"\x00" * 8
        + _utf("X.509")
        + struct.pack(">I", len(cert.der))
        + cert.der
    )
    store = _jks(_key_entry(_protect(_pkcs8(), "пароль"), [cert.der]) + trusted, 2)
    keys, certs = read_jks(store, "пароль")
    assert [k.d for k in keys] == [KEY.d] and certs == [cert.der, cert.der]
    assert read_jks(store, "пароль".encode()) == (keys, certs)  # bytes are UTF-8 text
    prefixed = b"Q" + b"\x00" * 5 + store
    assert read_key_file(prefixed, "пароль")[0][0].d == KEY.d


@pytest.mark.parametrize(
    ("store", "error"),
    [
        (_jks(b"", 0, magic=b"\xce\xce\xce\xce"), KeyFileError),
        (_jks(b"", 0, version=1), UnsupportedError),
        (_jks(struct.pack(">I", 9) + _utf("x") + b"\x00" * 8, 1), KeyFileError),
        (
            _jks(struct.pack(">I", 1) + _utf("a") + b"\x00" * 8 + struct.pack(">I", 999), 1),
            KeyFileError,
        ),
        (
            _jks(_key_entry(_protect(_pkcs8(), "pw", oid="1.3.6.1.4.1.42.2.19.1"), []), 1),
            UnsupportedError,
        ),
        (_jks(_key_entry(_protect(_pkcs8(), "pw"), [b"x"], cert_type="PGP"), 1), UnsupportedError),
        (
            _jks(
                _key_entry(
                    asn1.EncryptedPrivateKeyInfo(
                        {
                            "encryption_algorithm": {"algorithm": asn1.JKS_KEY_PROTECTOR},
                            "encrypted_data": b"short",
                        }
                    ).dump(),
                    [],
                ),
                1,
            ),
            KeyFileError,
        ),
        (_jks(_key_entry(b"\x30\x00", []), 1), KeyFileError),
    ],
    ids=[
        "jceks",
        "version-1",
        "unknown-entry",
        "truncated",
        "other-protector",
        "pgp-cert",
        "short-key",
        "bad-der",
    ],
)
def test_jks_errors(store, error):
    with pytest.raises(error):
        read_jks(store, "pw")


def test_load_key_skips_unusable_certificates():
    good = certificate_for(KEY)
    ecdsa = asn1.Certificate.load(good.der)
    ecdsa["tbs_certificate"]["subject_public_key_info"]["algorithm"]["algorithm"] = (
        "1.2.840.10045.2.1"
    )
    fields = ("tbs_certificate", "signature_algorithm", "signature_value")
    ecdsa_der = asn1.Certificate({k: ecdsa[k] for k in fields}).dump()
    assert Certificate(ecdsa_der).can_sign  # a signing certificate, but not for a ДСТУ key
    bags = [
        _bag(
            asn1.CERT_BAG,
            asn1.CertBag({"cert_id": asn1.X509_CERTIFICATE, "cert_value": b"junk"}).dump(),
        ),
        _bag(
            asn1.CERT_BAG,
            asn1.CertBag({"cert_id": asn1.X509_CERTIFICATE, "cert_value": ecdsa_der}).dump(),
        ),
        _bag(
            asn1.CERT_BAG,
            asn1.CertBag({"cert_id": asn1.X509_CERTIFICATE, "cert_value": good.der}).dump(),
        ),
        _bag(asn1.KEY_BAG, _pkcs8()),
    ]
    key = load_key(_pfx([_data_safe(bags)]), "pw")
    assert key.certificate == good


def test_pbes2_uses_the_containers_substitution_table():
    """dstu-engine's .pfx names the default ДКЕ; a container may name another one."""
    from uakep.gost28147 import DEFAULT_SBOX, pack_sbox

    other = DEFAULT_SBOX[::-1]
    salt, iv = b"\x33" * 32, b"\x44" * 8
    encrypted = GOST28147(pbkdf2(b"pw", salt, 1), other).encrypt_cfb(iv, _pkcs8())
    kdf = asn1.Pbkdf2Params(
        {"salt": salt, "iteration_count": 1, "prf": {"algorithm": asn1.GOST34311_HMAC}}
    )
    scheme = asn1.Gost28147Params({"iv": iv, "dke": pack_sbox(other)})
    params = asn1.Pbes2Params(
        {
            "key_derivation_func": {"algorithm": asn1.PBKDF2, "parameters": kdf},
            "encryption_scheme": {"algorithm": asn1.GOST28147_CFB, "parameters": scheme},
        }
    )
    data = asn1.EncryptedPrivateKeyInfo(
        {
            "encryption_algorithm": {"algorithm": asn1.PBES2, "parameters": params},
            "encrypted_data": encrypted,
        }
    ).dump()
    assert read_key_file(data, "pw")[0][0].d == KEY.d


# -- keys of other algorithms beside the ДСТУ 4145 one ----------------------------------------

EC, RSA = "1.2.840.10045.2.1", "1.2.840.113549.1.1.1"
ONLY_OTHER_KEYS = rf"holds no ДСТУ 4145 key, only {EC}, {RSA}$".replace(".", r"\.")


def _other_pkcs8(algorithm: str) -> bytes:
    """A PKCS#8 key of another algorithm, laid out as OpenSSL and Java write it."""
    if algorithm == EC:
        return other_keys.PrivateKeyInfo(
            {
                "version": 0,
                "private_key_algorithm": {
                    "algorithm": "ec",
                    "parameters": other_keys.ECDomainParameters(name="named", value="secp256r1"),
                },
                "private_key": other_keys.ECPrivateKey({"version": 1, "private_key": 0x1234}),
            }
        ).dump()
    textbook = {
        "version": 0,
        "modulus": 3233,
        "public_exponent": 17,
        "private_exponent": 2753,
        "prime1": 61,
        "prime2": 53,
        "exponent1": 53,
        "exponent2": 49,
        "coefficient": 38,
    }
    return other_keys.PrivateKeyInfo.wrap(other_keys.RSAPrivateKey(textbook), "rsa").dump()


def _shrouded(plain: bytes, password: bytes = b"pw", **pbes2) -> bytes:
    algorithm, encrypted = _pbes2(password, plain, **pbes2)
    return asn1.EncryptedPrivateKeyInfo(
        {"encryption_algorithm": algorithm, "encrypted_data": encrypted}
    ).dump()


def _cert_bag(cert: Certificate) -> bytes:
    value = asn1.CertBag({"cert_id": asn1.X509_CERTIFICATE, "cert_value": cert.der}).dump()
    return _bag(asn1.CERT_BAG, value)


@pytest.mark.parametrize("oid", [EC, RSA])
def test_a_lone_key_of_another_algorithm_is_unsupported(oid):
    with pytest.raises(UnsupportedError, match=rf"not a ДСТУ 4145 private key \({oid}\)"):
        read_key_file(_other_pkcs8(oid), "pw")


def test_jks_passes_over_keys_of_other_algorithms():
    cert = certificate_for(KEY)
    store = _jks(
        _key_entry(_protect(_other_pkcs8(EC), "pw"), [])
        + _key_entry(_protect(_pkcs8(), "pw"), [cert.der])
        + _key_entry(_protect(_other_pkcs8(RSA), "pw"), []),
        3,
    )
    keys, certs = read_jks(store, "pw")
    assert [k.d for k in keys] == [KEY.d] and certs == [cert.der]
    key = load_key(store, "pw")
    assert key.private_key.d == KEY.d and key.certificate == cert


def test_jks_with_only_other_keys_is_unsupported():
    entries = [_key_entry(_protect(_other_pkcs8(oid), "pw"), []) for oid in (RSA, EC, RSA)]
    with pytest.raises(UnsupportedError, match=ONLY_OTHER_KEYS):
        read_jks(_jks(b"".join(entries), 3), "pw")
    with pytest.raises(WrongPasswordError):  # the password is still checked first
        read_jks(_jks(entries[0], 1), "px")
    assert read_jks(_jks(b"", 0), "pw") == ([], [])  # no keys at all is not an error here


def test_pfx_passes_over_keys_of_other_algorithms():
    cert = certificate_for(KEY)
    nested = cades._seq(_bag(asn1.KEY_BAG, _other_pkcs8(EC)))
    pfx = _pfx(
        [
            _data_safe(
                [
                    _bag(asn1.SHROUDED_KEY_BAG, _shrouded(_other_pkcs8(EC))),
                    _bag(asn1.KEY_BAG, _other_pkcs8(RSA)),
                    _bag(asn1.SAFE_CONTENTS_BAG, nested),
                    _bag(asn1.SHROUDED_KEY_BAG, _shrouded(_pkcs8())),
                    _cert_bag(cert),
                ]
            )
        ]
    )
    keys, certs = read_pfx(pfx, "pw")
    assert [k.d for k in keys] == [KEY.d] and certs == [cert.der]
    key = load_key(pfx, "pw")
    assert key.private_key.d == KEY.d and key.certificate == cert


def test_pfx_with_only_other_keys_is_unsupported():
    nested = cades._seq(_bag(asn1.KEY_BAG, _other_pkcs8(EC)))
    bags = [
        _bag(asn1.KEY_BAG, _other_pkcs8(RSA)),
        _bag(asn1.SAFE_CONTENTS_BAG, nested),
        _bag(asn1.SHROUDED_KEY_BAG, _shrouded(_other_pkcs8(RSA))),
    ]
    with pytest.raises(UnsupportedError, match=ONLY_OTHER_KEYS):
        read_pfx(_pfx([_data_safe(bags)]), "pw")
    with pytest.raises(WrongPasswordError):
        read_pfx(_pfx([_data_safe(bags)]), "px")


# -- damaged certificates inside a key file -----------------------------------------------------


def _broken_usage(cert: Certificate) -> Certificate:
    """The certificate with a key usage extension that cannot be read."""
    return Certificate(
        edited_certificate(cert.der, lambda tbs: set_extension(tbs, "2.5.29.15", b"\x01\x02"))
    )


def _broken_key(cert: Certificate) -> Certificate:
    """The certificate, still for signing, with a public key that is no point on the curve."""
    return Certificate(
        edited_certificate(cert.der, lambda tbs: set_public_key(tbs, key=off_curve_key()))
    )


def test_load_key_passes_over_damaged_certificates():
    good = certificate_for(KEY)
    usage, key = _broken_usage(good), _broken_key(good)
    with pytest.raises(CertificateError):
        usage.can_sign  # noqa: B018
    assert key.can_sign
    with pytest.raises(CertificateError):
        key.public_key  # noqa: B018

    def pfx(*certs: Certificate) -> bytes:
        return _pfx([_data_safe([*map(_cert_bag, certs), _bag(asn1.KEY_BAG, _pkcs8())])])

    assert load_key(pfx(usage, key, good), "pw").certificate == good
    with pytest.raises(KeyFileError, match="no signing certificate") as raised:
        load_key(pfx(usage), "pw")
    assert type(raised.value) is KeyFileError
    with pytest.raises(KeyFileError, match="no key in the key file matches") as raised:
        load_key(pfx(key), "pw")
    assert type(raised.value) is KeyFileError


def test_load_key_with_a_damaged_certificate_argument():
    good = certificate_for(KEY)
    with pytest.raises(CertificateError):
        load_key(_pkcs8(), "pw", certificate=_broken_usage(good))
    with pytest.raises(KeyFileError, match="no key in the key file matches"):
        load_key(_pkcs8(), "pw", certificate=_broken_key(good))


# -- whole containers for the damage tests (test_mutations.py) ----------------------------------


def sample_pfx() -> bytes:
    """A PKCS#12 file as CAs lay it out: keys in the open safe, certificates encrypted."""
    keys = [
        _bag(asn1.SHROUDED_KEY_BAG, _shrouded(_pkcs8())),
        _bag(asn1.SHROUDED_KEY_BAG, _shrouded(_other_pkcs8(EC))),
    ]
    return _pfx([_data_safe(keys), _encrypted_safe([_cert_bag(certificate_for(KEY))])])


def sample_jks() -> bytes:
    """A Java KeyStore with a ДСТУ 4145 key, its certificate, and an RSA key beside them."""
    cert = certificate_for(KEY)
    entries = _key_entry(_protect(_pkcs8(), "pw"), [cert.der]) + _key_entry(
        _protect(_other_pkcs8(RSA), "pw"), []
    )
    return _jks(entries, 2)


def test_sample_containers_load():
    for sample in (sample_pfx(), sample_jks()):
        key = load_key(sample, "pw")
        assert key.private_key.d == KEY.d and key.certificate == certificate_for(KEY)
