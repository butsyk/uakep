"""Binary elliptic curves y^2 + xy = x^3 + a*x^2 + b over GF(2^m) (ДСТУ 4145-2002).

Points are affine ``(x, y)`` tuples of field elements; ``None`` is the point at infinity.
Scalar multiplication uses the López–Dahab Montgomery ladder (Hankerson, Menezes, Vanstone,
*Guide to Elliptic Curve Cryptography*, algorithm 3.40), which does the same field operations
for every scalar bit.
"""

from __future__ import annotations

from dataclasses import dataclass

from .gf2m import BinaryField

Point = tuple[int, int]


class InvalidPointError(ValueError):
    """Bytes or coordinates that do not describe a usable point on the curve."""


@dataclass(frozen=True, eq=False)
class Curve:
    """A ДСТУ 4145 curve: field, coefficients a (0 or 1) and b, base point and its order."""

    field: BinaryField
    a: int
    b: int
    order: int
    base: Point
    name: str | None = None

    def __post_init__(self) -> None:
        _check_parameters(self.field, self.a, self.b, self.order)
        if not self.contains(self.base):
            raise InvalidPointError("base point is not on the curve")

    @classmethod
    def from_params(
        cls,
        m: int,
        ks: tuple[int, ...] | list[int],
        a: int,
        b: int,
        order: int,
        base_compressed: int,
        name: str | None = None,
    ) -> Curve:
        """Build a curve from parameters as stored in certificates and key files."""
        f = BinaryField(m, ks)
        _check_parameters(f, a, b, order)  # before any arithmetic with them
        stub = _CurveMath(f, a, b)
        return cls(f, a, b, order, stub.decompress(base_compressed), name)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Curve):
            return NotImplemented
        return (
            self.field == other.field
            and self.a == other.a
            and self.b == other.b
            and self.order == other.order
            and self.base == other.base
        )

    def __hash__(self) -> int:
        return hash((self.field, self.a, self.b, self.order, self.base))

    @property
    def m(self) -> int:
        return self.field.m

    @property
    def ks(self) -> tuple[int, ...]:
        return self.field.ks

    @property
    def _math(self) -> _CurveMath:
        return _CurveMath(self.field, self.a, self.b)

    def contains(self, p: Point | None) -> bool:
        return self._math.contains(p)

    def add(self, p: Point | None, q: Point | None) -> Point | None:
        return self._math.add(p, q)

    def double(self, p: Point | None) -> Point | None:
        return self._math.add(p, p)

    def negate(self, p: Point | None) -> Point | None:
        return None if p is None else (p[0], p[0] ^ p[1])

    def mul(self, k: int, p: Point | None) -> Point | None:
        """k*P for any integer k."""
        if p is None or k == 0:
            return None
        if k < 0:
            return self.mul(-k, self.negate(p))
        return self._math.ladder(k, p)

    def mul_base(self, k: int) -> Point | None:
        return self.mul(k, self.base)

    def pad_scalar(self, k: int) -> int:
        """k + t*n with exactly ``order.bit_length() + 1`` bits; (k + t*n)*G = k*G.

        Scalar multiplication time then does not depend on the bit length of a secret
        scalar, a countermeasure against Minerva/TPM-FAIL style timing attacks.
        """
        n = self.order
        padded = k + n
        if padded.bit_length() == n.bit_length():
            padded += n
        return padded

    def compress(self, p: Point) -> int:
        return self._math.compress(p)

    def decompress(self, x: int) -> Point:
        return self._math.decompress(x)

    def is_valid_public_point(self, p: Point | None) -> bool:
        """On the curve, not infinity, and of order ``self.order``."""
        return p is not None and self.contains(p) and self.mul(self.order, p) is None


def _check_parameters(field: BinaryField, a: int, b: int, order: int) -> None:
    """Reject numbers that are no curve; they may come from a certificate or key file."""
    if a not in (0, 1):
        raise ValueError("ДСТУ 4145 curves have a = 0 or a = 1")
    if not 0 < b <= field.mask:
        raise ValueError("the coefficient b is not a non-zero field element")
    # A subgroup's order divides the curve's, which is below 2^(m+1) by Hasse's bound.
    if not 1 < order < 2 << field.m:
        raise ValueError("the base point's order does not fit the curve")


@dataclass(frozen=True)
class _CurveMath:
    f: BinaryField
    a: int
    b: int

    def contains(self, p: Point | None) -> bool:
        if p is None:
            return True
        f = self.f
        x, y = p
        if x >> f.m or y >> f.m:
            return False
        # y^2 + xy = x^3 + a x^2 + b
        x2 = f.sqr(x)
        lhs = f.sqr(y) ^ f.mul(x, y)
        rhs = f.mul(x2, x) ^ (x2 if self.a else 0) ^ self.b
        return lhs == rhs

    def add(self, p: Point | None, q: Point | None) -> Point | None:
        """Affine addition and doubling."""
        if p is None:
            return q
        if q is None:
            return p
        f = self.f
        x0, y0 = p
        x1, y1 = q
        if x0 != x1:
            lam = f.div(y0 ^ y1, x0 ^ x1)
            x2 = f.sqr(lam) ^ lam ^ x0 ^ x1 ^ self.a
        else:
            if y0 != y1 or x1 == 0:
                return None
            lam = x1 ^ f.div(y1, x1)
            x2 = f.sqr(lam) ^ lam ^ self.a
        y2 = f.mul(lam, x1 ^ x2) ^ x2 ^ y1
        return (x2, y2)

    def ladder(self, k: int, p: Point) -> Point | None:
        f = self.f
        mul, sqr = f.mul, f.sqr
        b = self.b
        x, y = p
        if x == 0:
            # (0, sqrt(b)) has order 2.
            return p if k & 1 else None
        x1, z1 = x, 1
        xx = sqr(x)
        x2, z2 = sqr(xx) ^ b, xx  # (x^4 + b, x^2) is 2P
        for i in range(k.bit_length() - 2, -1, -1):
            if (k >> i) & 1:
                t1, t2 = mul(x1, z2), mul(x2, z1)
                z1 = sqr(t1 ^ t2)
                x1 = mul(x, z1) ^ mul(t1, t2)
                xx, zz = sqr(x2), sqr(z2)
                x2, z2 = sqr(xx) ^ mul(b, sqr(zz)), mul(xx, zz)
            else:
                t1, t2 = mul(x2, z1), mul(x1, z2)
                z2 = sqr(t1 ^ t2)
                x2 = mul(x, z2) ^ mul(t1, t2)
                xx, zz = sqr(x1), sqr(z1)
                x1, z1 = sqr(xx) ^ mul(b, sqr(zz)), mul(xx, zz)
        if z1 == 0:
            return None
        if z2 == 0:
            return (x, x ^ y)
        # Recover y (algorithm 3.40, step 4).
        x3 = f.div(x1, z1)
        z1z2 = mul(z1, z2)
        t = mul(x1 ^ mul(x, z1), x2 ^ mul(x, z2)) ^ mul(sqr(x) ^ y, z1z2)
        y3 = mul(mul(x ^ x3, t), f.inv(mul(x, z1z2))) ^ y
        return (x3, y3)

    def compress(self, p: Point) -> int:
        """x with its lowest bit replaced by Tr(y/x) (ДСТУ 4145-2002, 6.9)."""
        x, y = p
        if x == 0:
            raise InvalidPointError("cannot compress a point with x = 0")
        return (x & ~1) | self.f.trace(self.f.div(y, x))

    def decompress(self, compressed: int) -> Point:
        """Inverse of :meth:`compress` (ДСТУ 4145-2002, 6.10)."""
        f = self.f
        if compressed < 0 or compressed >> f.m:
            raise InvalidPointError("compressed point does not fit the field")
        if compressed == 0:
            return (0, f.sqrt(self.b))
        k = compressed & 1
        x = compressed & ~1
        if f.trace(x) != self.a:
            x |= 1
        if x == 0:
            return (0, f.sqrt(self.b))
        x2 = f.sqr(x)
        w = x ^ self.a ^ f.div(self.b, x2)  # (x^3 + a x^2 + b) / x^2
        try:
            z = f.solve_quadratic(w)
        except ValueError:
            raise InvalidPointError("compressed point is not on the curve") from None
        if f.trace(z) != k:
            z ^= 1
        return (x, f.mul(z, x))


def _h(text: str) -> int:
    return int(text.replace(" ", ""), 16)


# The ten standard curves in a polynomial basis, as certificates and key files name them by
# OID: table 7 of «Вимоги до структури об'єктних ідентифікаторів» (order № 1236/5/453 of
# 20.08.2012). tests/data/oid-requirements holds the table; the tests compare each curve.
DSTU_PB_163 = Curve(
    BinaryField(163, (3, 6, 7)),
    a=1,
    b=_h("5 FF610846 2A2DC821 0AB40392 5E638A19 C1455D21"),
    order=_h("4 00000000 00000000 0002BEC1 2BE2262D 39BCF14D"),
    base=(
        _h("2 E2F85F5D D74CE983 A5C42372 29DAF8A3 F35823BE"),
        _h("3 826F008A 8C51D7B9 5284D9D0 3FF0E00C E2CD723A"),
    ),
    name="DSTU_PB_163",
)

DSTU_PB_167 = Curve(
    BinaryField(167, (6,)),
    a=1,
    b=_h("6E E3CEEB23 0811759F 20518A09 30F1A431 5A827DAC"),
    order=_h("3F FFFFFFFF FFFFFFFF FFFFB12E BCC7D7F2 9FF7701F"),
    base=(
        _h("7A 1F665378 6A681928 03910A3D 30B2A201 8B21CD54"),
        _h("5F 49EB2678 1C0EC6B8 909156D9 8ED435E4 5FD59918"),
    ),
    name="DSTU_PB_167",
)

DSTU_PB_173 = Curve(
    BinaryField(173, (1, 2, 10)),
    a=0,
    b=_h("1085 76C80499 DB2FC16E DDF6853B BB278F6B 6FB437D9"),
    order=_h("800 00000000 00000000 00189B4E 67606E38 25BB2831"),
    base=(
        _h("4D4 1A619BCC 6EADF044 8FA22FAD 567A9181 D37389CA"),
        _h("10B5 1CC12849 B234C75E 6DD2028B F7FF5C1C E0D991A1"),
    ),
    name="DSTU_PB_173",
)

DSTU_PB_179 = Curve(
    BinaryField(179, (1, 2, 4)),
    a=1,
    b=_h("4A6E0 85652643 6F2F88DD 07A341E3 2D041845 72BEB710"),
    order=_h("3FFFF FFFFFFFF FFFFFFFF FFB98196 0435FE5A B64236EF"),
    base=(
        _h("6BA06 FE51464B 2BD26DC5 7F48819B A9954667 022C7D03"),
        _h("25FBC 363582DC EC065080 CA8287AA FF09788A 66DC3A9E"),
    ),
    name="DSTU_PB_179",
)

DSTU_PB_191 = Curve(
    BinaryField(191, (9,)),
    a=1,
    b=_h("7bc86e2102902ec4d5890e8b6b4981ff27e0482750fefc03"),
    order=_h("40000000000000000000000069a779cac1dabc6788f7474f"),
    base=(
        _h("714114b762f2ff4a7912a6d2ac58b9b5c2fcfe76daeb7129"),
        _h("29c41e568b77c617efe5902f11db96fa9613cd8d03db08da"),
    ),
    name="DSTU_PB_191",
)

DSTU_PB_233 = Curve(
    BinaryField(233, (1, 4, 9)),
    a=1,
    b=_h("69 73B15095 675534C7 CF7E64A2 1BD54EF5 DD3B8A03 26AA936E CE454D2C"),
    order=_h("100 00000000 00000000 00000000 0013E974 E72F8A69 22031D26 03CFE0D7"),
    base=(
        _h("3F CDA526B6 CDF83BA1 118DF35B 3C31761D 3545F327 28D003EE B25EFE96"),
        _h("9C A8B57A93 4C54DEED A9E54A7B BAD95E3B 2E91C54D 32BE0B9D F96D8D35"),
    ),
    name="DSTU_PB_233",
)

DSTU_PB_257 = Curve(
    BinaryField(257, (12,)),
    a=0,
    b=_h("01 CEF49472 0115657E 18F938D7 A7942394 FF9425C1 458C5786 1F9EEA6A DBE3BE10"),
    order=_h("80000000 00000000 00000000 00000000 6759213A F182E987 D3E17714 907D470D"),
    base=(
        _h("2A29EF20 7D0E9B6C 55CD260B 306C7E00 7AC491CA 1B10C623 34A9E8DC D8D20FB7"),
        _h("01 0686D41F F744D444 9FCCF6D8 EEA03102 E6812C93 A9D60B97 8B702CF1 56D814EF"),
    ),
    name="DSTU_PB_257",
)

DSTU_PB_307 = Curve(
    BinaryField(307, (2, 4, 8)),
    a=1,
    b=_h("393C7 F7D53666 B5054B5E 6C6D3DE9 4F4296C0 C599E2E2 E241050D F18B6090 BDC90186 904968BB"),
    order=_h(
        "3FFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFC079C2 F3825DA7 0D390FBB A588D460 4022B7B7"
    ),
    base=(
        _h(
            "216EE 8B189D29 1A022498 4C1E92F1 D16BF75C CD825A08 7A239B27 6D316774 3C52C02D 6E7232AA"
        ),
        _h(
            "5D930 6BACD22B 7FAEB09D 2E049C6E 2866C5D1 677762A8 F2F2DC9A 11C7F7BE 8340AB22 37C7F2A0"
        ),
    ),
    name="DSTU_PB_307",
)

DSTU_PB_367 = Curve(
    BinaryField(367, (21,)),
    a=1,
    b=_h(
        "43FC 8AD242B0 B7A6F3D1 627AD565 4447556B 47BF6AA4 A64B0C2A FE42CADA B8F93D92 394C79A7 "
        "9755437B 56995136"
    ),
    order=_h(
        "4000 00000000 00000000 00000000 00000000 00000000 009C300B 75A3FA82 4F22428F D28CE881 "
        "2245EF44 049B2D49"
    ),
    base=(
        _h(
            "324A 6EDDD512 F08C49A9 9AE0D3F9 61197A76 413E7BE8 1A400CA6 81E09639 B5FE12E5 "
            "9A109F78 BF4A3735 41B3B9A1"
        ),
        _h(
            "1AB 597A5B44 77F59E39 539007C7 F977D1A5 67B92B04 3A49C6B6 1984C3FE 3481AAF4 54CD41BA "
            "1F051626 442B3C10"
        ),
    ),
    name="DSTU_PB_367",
)

DSTU_PB_431 = Curve(
    BinaryField(431, (1, 3, 5)),
    a=1,
    b=_h(
        "03CE 10490F6A 708FC26D FE8C3D27 C4F94E69 0134D5BF F988D8D2 8AAEAEDE 975936C6 "
        "6BAC536B 18AE2DC3 12CA4931 17DAA469 C640CAF3"
    ),
    order=_h(
        "3FFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFBA3175 458009A8 "
        "C0A724F0 2F81AA8A 1FCBAF80 D90C7A95 110504CF"
    ),
    base=(
        _h(
            "1A62 BA79D981 33A16BBA E7ED9A8E 03C32E08 24D57AEF 72F88986 874E5AAE 49C27BED "
            "49A2A950 58068426 C2171E99 FD3B43C5 947C857D"
        ),
        _h(
            "70B5 E1E14031 C1F70BBE FE96BDDE 66F45175 4B4CA5F4 8DA241F3 31AA396B 8D1839A8 "
            "55C1769B 1EA14BA5 3308B5E2 723724E0 90E02DB9"
        ),
    ),
    name="DSTU_PB_431",
)

NAMED_CURVES: dict[str, Curve] = {
    c.name: c  # type: ignore[misc]
    for c in (
        DSTU_PB_163,
        DSTU_PB_167,
        DSTU_PB_173,
        DSTU_PB_179,
        DSTU_PB_191,
        DSTU_PB_233,
        DSTU_PB_257,
        DSTU_PB_307,
        DSTU_PB_367,
        DSTU_PB_431,
    )
}
