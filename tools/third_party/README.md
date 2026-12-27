# Third-party code for the PC tools

Unmodified; never edit it. `tests/run.sh` checks the files against `pyhsslms.sha256`.

| Library | Version | Source | Licence | Use |
| --- | --- | --- | --- | --- |
| pyhsslms | 2.0.1 | PyPI source package, SHA-256 `1bac99cd1ec1433e13c620dfb24498f45fdf1b4d9ff392ca8d7461a68019b7b2` | BSD 3-clause (`pyhsslms/LICENSE.txt`) | LMS key generation and signing in `tools/lms_signer.py` |

Only the package folder and the licence are kept. Its own file handling is not used: it writes the state after
signing, and `tools/lms_signer.py` has to do that before.
