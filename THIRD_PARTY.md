# Third-party code and test vectors

All of it is stored unmodified. The host tests (`bash tests/run.sh`) check the vendored libraries and the downloaded
vector files against stored SHA-256 sums. This is a record of what the sources say, not legal advice.

| Component | Version and commit | Licence | Where | Used for |
| --- | --- | --- | --- | --- |
| [mlkem-native](https://github.com/pq-code-package/mlkem-native) | `v2.1.0`, `4d69d6b0358e678e3a694ea1bb8404a41770f68e` | Apache-2.0 OR ISC OR MIT, `LICENSE` in its folder | `firmware/third_party/mlkem-native/` | ML-KEM-768 |
| [XKCP](https://github.com/XKCP/XKCP), one file | `79847d2922fff4470ca640dfa9de4fd9ea8be43a` (2026-12-10) | CC0-1.0, in the header of the file | `firmware/third_party/xkcp/` | Keccak-f[1600] of ML-KEM |
| [Monocypher](https://monocypher.org) | `4.0.3`, `ab2b16dd619ad5f6979a4fbe69cfa324a6fcc35f` | BSD-2-Clause OR CC0-1.0, `LICENCE.md` in its folder | `firmware/third_party/monocypher/` | X25519 |
| [pyhsslms](https://github.com/russhousley/pyhsslms) | `2.0.1`, PyPI source package, SHA-256 `1bac99cd1ec1433e13c620dfb24498f45fdf1b4d9ff392ca8d7461a68019b7b2` | BSD-3-Clause, `LICENSE.txt` in its folder | `tools/third_party/pyhsslms/` | LMS signatures on the PC |
| [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server), ML-KEM vectors | `v1.1.0.43`, `975de31eb83d87039ec88934fdc47d8c312b892d` | NIST licence, notice in `NIST_README.md` | `tests/vectors/acvp/` | Tests only |
| [Wycheproof](https://github.com/C2SP/wycheproof), ML-KEM-768 and X25519 vectors | `3fa63dd0344abb611f1fb1d77e119938603ea230` | Apache-2.0, `LICENSE` in its folder | `tests/vectors/wycheproof/` | Tests only |

More on what was taken and how to check it: `firmware/third_party/README.md`, `tools/third_party/README.md` and
`tests/vectors/README.md`.

## Compatible with this project's MIT licence?

**Yes, every entry.** All of these licences are permissive: the code may be distributed beside MIT code. Each component stays under
its own licence; the MIT licence in `LICENSE` covers only this project's own files.

| Component | Taken under | What it asks for | Done by |
| --- | --- | --- | --- |
| mlkem-native | MIT, of the three offered | Keep the copyright and licence text | `LICENSE` and file headers kept |
| XKCP file | CC0-1.0 | Nothing | – |
| Monocypher | CC0-1.0 or BSD-2-Clause | Nothing, or keep the notice | `LICENCE.md` kept |
| pyhsslms | BSD-3-Clause | Keep the notice; no advertising with the author's name | `LICENSE.txt` kept |
| NIST ACVP vectors | NIST licence | Keep the whole notice, name NIST as the source | `NIST_README.md` kept, NIST named in `README.md` |
| Wycheproof vectors | Apache-2.0 | Keep the licence text, mark changes | `LICENSE` kept, files unchanged |
| ST's generated code, `firmware/cubemx/` | BSD-3-Clause (HAL, drivers, system calls); Apache-2.0 (CMSIS) | Keep the notices | ST's licence files kept |

Whoever distributes a firmware **binary** has to pass on the notices of the parts in it as well.
