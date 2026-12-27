# Third-party code

Never modify anything in the subdirectories here. To update, replace the whole directory from a new
release tag and regenerate the checksum file.

## mlkem-native

| | |
| --- | --- |
| Source | https://github.com/pq-code-package/mlkem-native |
| Release tag | `v2.1.0` (2026-11-26) |
| Commit | `4d69d6b0358e678e3a694ea1bb8404a41770f68e` |
| Release tarball SHA-256 | `ae8d178cc14c15721644898cbe36234a434568306e8d5e3000e36b538f41d598` |
| Licence | Apache-2.0 OR ISC OR MIT (`mlkem/`); see `mlkem-native/LICENSE` for the test files |

This is a subset of the release; every file is byte-identical to it:

- `mlkem/`: the complete library, including its own native backends, none of which fits a Cortex-M33
- `test/notrandombytes/`, `test/test_vectors/expected_test_vectors.h`, and `gen_KAT.c`,
  `test_common.h`, `test_namespace.h` from `test/src/`: used by the host tests only
- `LICENSE`, `META.yml` (expected KAT hashes), `README.md`, `SECURITY.md`

Proofs, examples, benchmarks and the other backends' development sources are left out.

`mlkem-native.sha256` lists the SHA-256 of each file. The host test `third_party_unmodified` checks it;
by hand: `sha256sum -c mlkem-native.sha256` in this directory.

The project's configuration is outside this directory, in `firmware/lib/mlkem/mlkem_config.h`.

## XKCP

| | |
| --- | --- |
| Source | https://github.com/XKCP/XKCP, `lib/low/KeccakP-1600/ARM/` |
| Commit | `79847d2922fff4470ca640dfa9de4fd9ea8be43a` (2026-12-10) |
| Licence | CC0-1.0 (public domain), in the header of the file; see also `xkcp/LICENSE` |

One byte-identical file: `KeccakP-1600-inplace-32bi-armv7m-le-gcc.s`, Keccak-f[1600] for ARMv7-M by Ronny Van Keer.
`xkcp.sha256` lists the files.

It is used only through the glue in `firmware/lib/mlkem/m33/`, and not at all with `SECURECAN_XKCP_KECCAK=OFF`.

## Monocypher

| | |
| --- | --- |
| Source | https://monocypher.org, https://github.com/LoupVaillant/Monocypher |
| Release tag | `4.0.3` (2026-06-15) |
| Commit | `ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f` |
| Release tarball SHA-512 | `40904ada5c7ee4f7741733e38b69a30a4b0561cbffba5ffe7c2dce16136d540251ec0d9056ff606510d3b5b708fb8a40db7e0870d4a0b2dc17ba2bfb880f8965`, as published next to it |
| Licence | BSD-2-Clause OR CC0-1.0; see `monocypher/LICENCE.md` |

This is a subset of the release; every file is byte-identical to it: `src/monocypher.c`,
`src/monocypher.h` and the licence, authors, readme and changelog files. The optional Ed25519 code,
the documentation and the library's own tests are left out.

Only X25519 is used, through `firmware/lib/x25519/`. The linker drops the rest of the library.
`monocypher.sha256` lists the SHA-256 of each file; the same host test checks it.
