# Standard curves of ДСТУ 4145-2002

Table 7 of «Вимоги до структури об'єктних ідентифікаторів для криптоалгоритмів, що є державними стандартами», approved by order № 1236/5/453 of the Ministry of Justice and Держспецзв'язку of 20.08.2012 (registered as № 1399/21711). The table gives the ten standard curves in a polynomial basis: for each, its number under the named-curve OID, the field, the coefficients A and B, the order n and the base point. Certificates and key files that name a curve by OID mean these.

Table 2 of the same text gives the OIDs themselves. Its part on asymmetric algorithms names the ten curves under four arcs: ДСТУ 4145 with the ГОСТ 34.311 hash, and with Купина-256, Купина-384 and Купина-512. Each arc numbers the curves as table 7 does.

- **Source:** [zakon.rada.gov.ua/laws/show/z1399-12](https://zakon.rada.gov.ua/laws/show/z1399-12), the print view (`/print`).
- **Version:** the text as amended by orders № 914/5/268 of 17.05.2013, № 3354/5/730 of 24.11.2016, № 1017/5/206 of 29.03.2017 and № 3599/5/618 of 17.11.2017. The requirements lost force on 2020-01-01 (order № 3563/5/610 of 18.11.2019). No later act with this table was found, so it stays the published definition of these OIDs.
- **Fetched:** `table7.txt` on 2026-11-21, `table2-asymmetric.txt` on 2026-12-19. On that second date the page still gave table 7 byte for byte.
- **License:** an official document; Ukrainian copyright law does not protect official documents.
- **Checksums:** `SHA256SUMS`; `tests/test_data.py` fails if a file changes.

| File | Contents |
| --- | --- |
| `table7.txt` | The page's text from the sentence that introduces table 7 to the end of the table: HTML tags replaced by line breaks, entities decoded, white space collapsed, empty lines dropped. Long numbers keep the spaces where the page wraps them. |
| `table2-asymmetric.txt` | The same conversion of table 2, from its row «Асиметричні алгоритми» (`1.2.804.2.1.1.1.1.3`) to its last row: the OIDs of ДСТУ 4145 signatures, their key formats and named curves, in a polynomial and in an optimal normal basis, and the rows between them for ГОСТ 34.310 and key agreement. |

Each row of table 7 is five lines: the curve's label, its number under the OID, the field as `(m, k)` or `(m, k1, k2, k3)` padded with zeros, then `A= B= n=`, then the base point `X= Y=`.

Each row of table 2 is a description, a short label and the OID. The page wraps some labels over two lines, and writes some of them with a Cyrillic «С» or «о» in place of the Latin letter; the file keeps both as they are.

Two independent implementations carry the same ten curves, compared number by number on the fetch date: BouncyCastle's `DSTU4145NamedCurves.java` (bc-java, commit `45a658b`) and dstu-engine's `dstulib/params.c` (commit `c429dbe`).
