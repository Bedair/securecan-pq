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

- `mlkem/`: the complete library, including native backends that this project does not enable
- `test/notrandombytes/`, `test/test_vectors/expected_test_vectors.h`, and `gen_KAT.c`,
  `test_common.h`, `test_namespace.h` from `test/src/`: used by the host tests only
- `LICENSE`, `META.yml` (expected KAT hashes), `README.md`, `SECURITY.md`

Proofs, examples, benchmarks and the other backends' development sources are left out.

`mlkem-native.sha256` lists the SHA-256 of each file. The host test `third_party_unmodified` checks it;
by hand: `sha256sum -c mlkem-native.sha256` in this directory.

The project's configuration is outside this directory, in `firmware/lib/mlkem/mlkem_config.h`.
