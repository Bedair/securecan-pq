# Test vectors

Unmodified files from their publishers. A host test checks each folder against its `.sha256` file at every run, and
`.gitattributes` keeps git from changing line endings.

## `acvp/`: NIST ACVP, ML-KEM

| | |
| --- | --- |
| Source | https://github.com/usnistgov/ACVP-Server, `gen-val/json-files/ML-KEM-*` |
| Release, commit | `v1.1.0.43`, `975de31eb83d87039ec88934fdc47d8c312b892d` |
| Licence | NIST licence: free use and distribution with the notice kept intact. The notice is in `NIST_README.md`, the repository's `README.md` under another name |
| Files | `prompt.json` and `expectedResults.json` of three sets: `keyGen-FIPS203`, `encapDecap-FIPS203`, `encapDecap-FIPS203-tr1` |

Source of these vectors: National Institute of Standards and Technology (NIST).

## `wycheproof/`: Project Wycheproof, ML-KEM-768 and X25519

| | |
| --- | --- |
| Source | https://github.com/C2SP/wycheproof, `testvectors_v1/` |
| Commit | `3fa63dd0344abb611f1fb1d77e119938603ea230` |
| Licence | Apache-2.0, in `wycheproof/LICENSE` |

## Who runs them

| Vectors | PC (`bash tests/run.sh`) | Board |
| --- | --- | --- |
| ML-KEM-768, both sources | `mlkem_acvp_wycheproof` | `tools/mlkem_test.py` |
| X25519 | `test_x25519` | – |

`tools/mlkem_vectors.py` reads the ML-KEM files for both. The other files in this folder, `*_vectors.h`, name their own sources.

## Check the origin

The files were compared with the git object names at these commits. To repeat it:

```bash
git hash-object --no-filters tests/vectors/acvp/ML-KEM-keyGen-FIPS203/prompt.json   # 0d701155b53e0da51cfffebd81abc6deb5be4878
curl -s "https://api.github.com/repos/usnistgov/ACVP-Server/contents/gen-val/json-files/ML-KEM-keyGen-FIPS203?ref=975de31eb83d87039ec88934fdc47d8c312b892d"
```
