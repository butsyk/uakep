"""Shared fixtures: test data paths and the JavaScript peer in interop/.

The peer is a compatibility check, not a source of truth.
"""

from __future__ import annotations

import contextlib
import functools
import json
import os
import re
import shutil
import signal
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(__file__).resolve().parent / "data"
INTEROP = ROOT / "interop"


def data_file(*parts: str) -> bytes:
    return DATA.joinpath(*parts).read_bytes()


class PeerHarness:
    """A running ``node interop/harness.mjs``; one JSON request and answer per line."""

    def __init__(self) -> None:
        self._proc = subprocess.Popen(
            ["node", str(INTEROP / "harness.mjs")],
            cwd=INTEROP,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def call(self, op: str, **kwargs: object) -> dict:
        assert self._proc.stdin is not None and self._proc.stdout is not None
        self._proc.stdin.write(json.dumps({"op": op, **kwargs}) + "\n")
        self._proc.stdin.flush()
        line = self._proc.stdout.readline()
        if not line:
            raise RuntimeError("peer harness exited")
        answer = json.loads(line)
        if "error" in answer:
            raise RuntimeError(f"peer harness: {answer['error']}")
        return answer

    def close(self) -> None:
        if self._proc.stdin:
            self._proc.stdin.close()
        self._proc.wait(timeout=10)


def _node_packages_installed() -> bool:
    packages = json.loads((INTEROP / "package.json").read_text())["dependencies"]
    return all((INTEROP / "node_modules" / name).is_dir() for name in packages)


@pytest.fixture(scope="session")
def peer():
    if shutil.which("node") is None:
        pytest.fail("node is not installed")
    if not _node_packages_installed():
        pytest.fail("the JavaScript peer is not installed: run `npm ci --prefix interop`")
    harness = PeerHarness()
    yield harness
    harness.close()


@pytest.fixture(scope="session")
def interop_rounds() -> int:
    return int(os.environ.get("UAKEP_INTEROP_ROUNDS", "30"))


def official_curves() -> dict[int, tuple]:
    """The ten standard curves of table 7 (tests/data/oid-requirements), by their OID number.

    Each is ``(m, ks, a, b, order, (x, y))``, read from the official text and nothing else.
    """
    lines = data_file("oid-requirements", "table7.txt").decode().splitlines()

    def number(text: str) -> int:
        return int(text.replace(" ", ""), 16)  # the page wraps long numbers with spaces

    curves = {}
    for at, line in enumerate(lines):
        if not line.endswith("(PB)"):
            continue
        m, *ks = (int(part) for part in lines[at + 2].strip("()").split(","))
        assert line == f"m{m}(PB)", line
        curve = re.fullmatch(r"A=([01]) B=([0-9A-Fa-f ]+) n=([0-9A-Fa-f ]+)", lines[at + 3])
        base = re.fullmatch(r"X=([0-9A-Fa-f ]+) Y=([0-9A-Fa-f ]+)", lines[at + 4])
        curves[int(lines[at + 1])] = (
            m,
            tuple(k for k in ks if k),  # a trinomial's row is padded with zeros
            int(curve[1]),
            number(curve[2]),
            number(curve[3]),
            (number(base[1]), number(base[2])),
        )
    return curves


def official_curve_oids() -> dict[str, int]:
    """The OIDs that name a standard curve in a polynomial basis, each with its field degree.

    Read from table 2 of the same text (tests/data/oid-requirements) and nothing else. A row is
    a description that gives the degree, a label, which the page may wrap, and the OID.
    """
    lines = data_file("oid-requirements", "table2-asymmetric.txt").decode().splitlines()
    described = "Ступінь розширення основного поля стандартної еліптичної кривої m="
    oids = {}
    for at, line in enumerate(lines):
        if not line.startswith(described):
            continue
        m = int(line.removeprefix(described))
        end = next(i for i in range(at + 1, len(lines)) if re.fullmatch(r"[0-9.]+", lines[i]))
        label = "".join(lines[at + 1 : end])
        if label.endswith("(ONB)"):
            continue  # an optimal normal basis: not what uakep reads
        assert label.endswith(f"m{m}(PB)"), label
        assert lines[end] not in oids
        oids[lines[end]] = m
    return oids


def certificate_for(key, template="DSTU_sign.cer", *, valid=None):
    """A copy of a certificate carrying ``key``'s public key and key identifier.

    ``template`` names a ЦЗО test certificate, or is a Certificate. The issuer's signature on
    the copy no longer matches; CMS signing and verification do not look at it unless they are
    given trusted CA certificates. The ДСТУ 7564 template gives a Купина certificate.
    ``valid``, a (not_before, not_after) pair, replaces the template's validity.
    """
    from asn1crypto import core, x509

    from uakep import asn1
    from uakep.certificate import Certificate
    from uakep.gost34311 import gost34311
    from uakep.kupyna import kupyna256

    if isinstance(template, str):
        source = Certificate.load(data_file("czo", template))
        kupyna_id = "7564" in template
    else:
        source, kupyna_id = template, False
    cert = asn1.Certificate.load(source.der)
    tbs = cert["tbs_certificate"]
    octets = key.public_key().to_octet_string()
    spki = tbs["subject_public_key_info"]
    tbs["subject_public_key_info"] = asn1.SubjectPublicKeyInfo(
        {
            "algorithm": spki["algorithm"],
            "public_key": core.BitString.load(bytes([0x03, len(octets) + 1, 0]) + octets),
        }
    )
    key_id = kupyna256(octets) if kupyna_id else gost34311(octets)

    class _Extension(core.Sequence):
        _fields = [("extn_id", core.ObjectIdentifier), ("extn_value", core.OctetString)]  # noqa: RUF012

    ski = x509.Extension.load(
        _Extension({"extn_id": "2.5.29.14", "extn_value": core.OctetString(key_id).dump()}).dump()
    )
    others = [e for e in tbs["extensions"] if e["extn_id"].dotted != "2.5.29.14"]
    tbs["extensions"] = x509.Extensions([*others, ski])
    if valid is not None:
        tbs["validity"] = x509.Validity(
            {
                "not_before": x509.Time(name="utc_time", value=valid[0]),
                "not_after": x509.Time(name="utc_time", value=valid[1]),
            }
        )
    fields = ("tbs_certificate", "signature_algorithm", "signature_value")
    cert = asn1.Certificate({name: cert[name] for name in fields})
    return Certificate(cert.dump())


# A signer valid now and then while LocalTsa's certificate is (2017-11-01 to 2022-11-01), so the
# local TSA's stamps fall inside both.
LOCAL_TSA_YEARS = (datetime(2018, 1, 1, tzinfo=UTC), datetime(2022, 1, 1, tzinfo=UTC))


def issued_by(cert, ca_key, ca, *, algorithm=None, digest=None):
    """``cert`` issued by ``ca``: its issuer set to ``ca``'s subject, its TBSCertificate signed
    with ``ca_key`` under ``algorithm`` over ``digest`` (ДСТУ 4145 over ГОСТ 34.311 by default).
    """
    from asn1crypto import core, x509

    from uakep import asn1, cades
    from uakep.certificate import Certificate
    from uakep.gost34311 import gost34311

    algorithm = algorithm or asn1.DSTU4145_LE
    parsed = asn1.Certificate.load(cert.der)
    tbs = parsed["tbs_certificate"]
    tbs["issuer"] = x509.Name.load(ca.subject_der)
    tbs["signature"] = {"algorithm": algorithm}
    tbs = asn1.TbsCertificate.load(tbs.dump())
    signature = ca_key.sign((digest or gost34311)(tbs.dump()))
    value = cades._der(0x03, b"\x00" + core.OctetString(signature).dump())
    signed = asn1.Certificate(
        {
            "tbs_certificate": tbs,
            "signature_algorithm": {"algorithm": algorithm},
            "signature_value": core.BitString.load(value),
        }
    )
    return Certificate(signed.dump())


@functools.cache
def czo_chain():
    """(signer, CA, root) of ЦЗО's CAdES-X Long-Full example.

    Its certificateValues attribute holds ЦЗО's test CA and root certificates: the CA signed
    the certificates of the examples' signers and TSA, the root signed the CA's.
    """
    from asn1crypto import core

    from uakep import asn1
    from uakep.certificate import Certificate

    sd = asn1.ContentInfo.load(data_file("czo", "DSTU_CAdES-X_Long-Full.p7s"))["content"]
    signer = Certificate(sd["certificates"][0].dump())
    values = next(
        a["values"][0]
        for a in sd["signer_infos"][0]["unsigned_attrs"]
        if a["type"].dotted == "1.2.840.113549.1.9.16.2.23"  # certificateValues
    )
    ca, root = (Certificate(c.dump()) for c in core.SequenceOf.load(values.dump(), spec=core.Any))
    return signer, ca, root


# Every public field of a Certificate that is read from its bytes.
CERTIFICATE_FIELDS = (
    "owner_name",
    "drfo",
    "edrpou",
    "key_usage",
    "can_sign",
    "extended_key_usage",
    "issuer_der",
    "subject_der",
    "subject_key_identifier",
    "authority_key_identifier",
    "tsp_url",
    "ocsp_url",
    "public_key_algorithm",
    "public_key",
    "dke",
    "signature_algorithm",
    "tbs_der",
    "signature",
)


def edited_certificate(der: bytes, edit) -> bytes:
    """``der`` after ``edit(tbs)`` changed its TBSCertificate; the old signature stays on it."""
    from uakep import asn1

    cert = asn1.Certificate.load(der)
    edit(cert["tbs_certificate"])
    cert["tbs_certificate"] = asn1.TbsCertificate.load(cert["tbs_certificate"].dump())
    fields = ("tbs_certificate", "signature_algorithm", "signature_value")
    return asn1.Certificate({name: cert[name] for name in fields}).dump()


def set_extension(tbs, oid: str, value: bytes) -> None:
    """Add or replace the extension ``oid``; ``value`` is its content, well-formed or not."""
    from asn1crypto import core, x509

    class _Extension(core.Sequence):
        _fields = [("extn_id", core.ObjectIdentifier), ("extn_value", core.OctetString)]  # noqa: RUF012

    added = x509.Extension.load(_Extension({"extn_id": oid, "extn_value": value}).dump())
    kept = [e for e in tbs["extensions"] if e["extn_id"].dotted != oid]
    tbs["extensions"] = x509.Extensions([*kept, added])


def set_public_key(tbs, *, algorithm: bytes | None = None, key: bytes | None = None) -> None:
    """Replace the DER AlgorithmIdentifier or the DER BIT STRING of the certificate's key."""
    from uakep import asn1, cades

    spki = tbs["subject_public_key_info"]
    tbs["subject_public_key_info"] = asn1.SubjectPublicKeyInfo.load(
        cades._seq(algorithm or spki["algorithm"].dump(), key or spki["public_key"].dump())
    )


def off_curve_key() -> bytes:
    """A DER BIT STRING for a key on DSTU_PB_257 whose x has no point on the curve."""
    from asn1crypto import core

    from uakep.curve import DSTU_PB_257, InvalidPointError

    x = 2
    while True:
        try:
            DSTU_PB_257.decompress(x)
        except InvalidPointError:
            break
        x += 2
    octets = core.OctetString(x.to_bytes(33, "little")).dump()
    return bytes([0x03, len(octets) + 1, 0]) + octets


def certificate_with_curve(m, k, a, b, order, base, template="DSTU_sign.cer"):
    """A ЦЗО test certificate whose key parameters spell out a curve over t^m + t^k + 1.

    ``b`` and ``base`` (the compressed base point) are little-endian bytes, as in certificates.
    Nothing checks the numbers here: that is the reader's job.
    """
    from asn1crypto import core

    from uakep import asn1
    from uakep.certificate import Certificate

    cert = asn1.Certificate.load(data_file("czo", template))
    tbs = cert["tbs_certificate"]
    spki = tbs["subject_public_key_info"]
    params = asn1.DstuParams(
        {
            "curve": asn1.CurveSpec(
                name="explicit",
                value={
                    "field": {"m": m, "poly": asn1.Polynomial(name="trinomial", value=k)},
                    "a": a,
                    "b": b,
                    "n": order,
                    "bp": base,
                },
            )
        }
    )
    tbs["subject_public_key_info"] = asn1.SubjectPublicKeyInfo(
        {
            "algorithm": {
                "algorithm": spki["algorithm"]["algorithm"].dotted,
                "parameters": core.Any.load(params.dump()),
            },
            "public_key": spki["public_key"],
        }
    )
    fields = ("tbs_certificate", "signature_algorithm", "signature_value")
    return Certificate(asn1.Certificate({name: cert[name] for name in fields}).dump())


class TooSlow(BaseException):
    """Raised by ``time_limit``; a BaseException, so that no ``except Exception`` hides it."""


@contextlib.contextmanager
def time_limit(seconds: float):
    """Stop the block with TooSlow after ``seconds``; no limit where SIGALRM is missing."""
    if not hasattr(signal, "SIGALRM"):  # Windows
        yield
        return

    def stop(signum, frame):
        raise TooSlow(f"still running after {seconds} s")

    previous = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def sample_tsa_certificate():
    """The TSA certificate inside the tax receipt sample's time-stamp token."""
    from uakep import asn1
    from uakep.certificate import Certificate

    sd = asn1.ContentInfo.load(data_file("tax", "receipt.xml.signed"))["content"]
    token = asn1.ContentInfo.load(sd["signer_infos"][0]["unsigned_attrs"][0]["values"][0].dump())
    return Certificate(token["content"]["certificates"][0].dump())


SAMPLE_STAMP_TIME = datetime(2020, 7, 21, 7, 37, 28, tzinfo=UTC)
TEST_TSA_POLICY = "1.2.804.2.1.1.1.2.3.1"


def tst_info(digest_oid, imprint, *, when=SAMPLE_STAMP_TIME, serial=1):
    """A DER TSTInfo for ``imprint``."""
    from asn1crypto import tsp

    return tsp.TSTInfo(
        {
            "version": "v1",
            "policy": TEST_TSA_POLICY,
            "message_imprint": {
                "hash_algorithm": {"algorithm": digest_oid},
                "hashed_message": imprint,
            },
            "serial_number": serial,
            "gen_time": when,
        }
    ).dump()


def timestamp_response(token, status="granted"):
    from asn1crypto import core

    from uakep import asn1

    value = {"status": {"status": status}}
    if token is not None:
        value["time_stamp_token"] = core.Any.load(token)
    return asn1.TimeStampResp(value).dump()


class LocalTsa:
    """A time-stamping authority for tests, signing with a known key; call it as ``post``.

    By default its certificate is a copy of the tax samples' TSA certificate (time-stamping
    only, valid 2017-11-01 to 2022-11-01) carrying the test key. Like ЦЗО's TSA, it signs a
    token in the family of the requested imprint.
    """

    def __init__(self, key, certificate=None, *, when=SAMPLE_STAMP_TIME, attach_certificate=None):
        self.key = key
        self.certificate = certificate or certificate_for(key, sample_tsa_certificate())
        self.when = when
        self.attach_certificate = attach_certificate  # None: as the request asks
        self.requests: list[tuple[str, bytes]] = []

    def token(
        self,
        tst,
        *,
        digest_oid=None,
        attach_certificate=True,
        content_type=None,
        econtent=True,
        unsigned_attrs=b"",
    ):
        """A DER token over the DER TSTInfo ``tst``."""
        from asn1crypto import core

        from uakep import asn1, cades

        digest_oid = digest_oid or asn1.GOST34311
        content_type = content_type or asn1.ID_TST_INFO
        signature_oid = asn1.DSTU4145_LE if digest_oid == asn1.GOST34311 else asn1.DSTU4145_KUPYNA
        digest = cades._DIGESTS[digest_oid]
        attrs = cades._der(
            0x31,
            cades._attribute(asn1.ID_CONTENT_TYPE, core.ObjectIdentifier(content_type))
            + cades._attribute(asn1.ID_MESSAGE_DIGEST, core.OctetString(digest(tst))),
        )
        sid = cades._der(0xA0, core.OctetString(self.certificate.subject_key_identifier).dump())
        signer_info = cades._seq(
            core.Integer(1).dump(),
            sid,
            cades._algorithm(digest_oid),
            b"\xa0" + attrs[1:],
            cades._algorithm(signature_oid),
            core.OctetString(self.key.sign(digest(attrs))).dump(),
            unsigned_attrs,
        )
        econtent_der = cades._der(0xA0, core.OctetString(tst).dump()) if econtent else b""
        signed_data = cades._seq(
            core.Integer(3).dump(),
            cades._der(0x31, cades._algorithm(digest_oid)),
            cades._seq(core.ObjectIdentifier(content_type).dump(), econtent_der),
            cades._der(0xA0, self.certificate.der) if attach_certificate else b"",
            cades._der(0x31, signer_info),
        )
        return cades._seq(
            core.ObjectIdentifier(asn1.ID_SIGNED_DATA).dump(), cades._der(0xA0, signed_data)
        )

    def stamp(self, digest_oid, data, **options):
        """A token over ``data``, hashed with ``digest_oid``."""
        from uakep import cades

        imprint = cades._DIGESTS[digest_oid](data)
        return self.token(
            tst_info(digest_oid, imprint, when=self.when), digest_oid=digest_oid, **options
        )

    def __call__(self, url, request):
        from asn1crypto import tsp

        self.requests.append((url, request))
        parsed = tsp.TimeStampReq.load(request)
        imprint = parsed["message_imprint"]
        digest_oid = imprint["hash_algorithm"]["algorithm"].dotted
        tst = tst_info(digest_oid, imprint["hashed_message"].native, when=self.when)
        attach = self.attach_certificate
        if attach is None:
            attach = parsed["cert_req"].native
        return timestamp_response(self.token(tst, digest_oid=digest_oid, attach_certificate=attach))
