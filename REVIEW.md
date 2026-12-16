# Review of pwninit.py

Reviewed at commit `a698093` ("Init"). "Verified" means I ran it or read the
exact code path; "Guess" means it is inferred and not reproduced.

## Test run

| Where | Python | Result |
| --- | --- | --- |
| WSL Kali | 3.14.10 | all 9 tests pass (gcc end-to-end test included) |
| WSL Kali | 3.13 | not run at baseline (pyelftools importable there) |
| Windows | 3.15.2 | 8 pass; `test_manual_patch_end_to_end` fails because Windows gcc writes `chall.exe`, not `chall` (test_pwninit.py:187). The tool targets Linux, so this is a test portability issue, not a tool bug. |

The suite is a hand-rolled runner (test_pwninit.py:211-216), with no network use
and no mocking. It stops at the first failure.

## Architecture

* `pwninit.py` is the CLI. `run()` (pwninit.py:47) works in this order: find the
  files, chmod +x, then `visit_libc` (fetch ld, unstrip), then find the files
  again, patch, and write `solve.py`.
* `src/core.py` handles detection (`find_binaries`, core.py:48), the libc
  version, `fetch_ld`, `unstrip_libc`, both patchers and `write_solvepy`.
* `src/version.py` reads the Ubuntu version from the libc bytes
  (version.py:95) and builds the package names.
* `src/deb.py` downloads a .deb and parses it in-process (ar, then data.tar.*).
* `src/elfutils.py` holds the pyelftools helpers. `src/templates.py` handles
  placeholder substitution. `src/config.py` holds the user defaults.
* `pwnsrc.py` downloads `glibc-source` and extracts single files from it.

## Default vs opt-in behaviour

Defaults (io12 v3.3.3 behaviour): patchelf patching (config.py:11), a
`<bin>_patched` copy, the `libc.so.6` symlink, fetching ld and unstripping.

Opt-in extras: `--manual-patch`, `-t`, `-o`, `-nu`, and `pwnsrc.py`.

**Verified deviation:** `config.DEFAULT_TEMPLATE = "full"` (config.py:5). So by
default `solve.py` comes from the `full` template, not io12's stub. Two places
contradict this: the config comment (config.py:1, "Defaults match io12") and the
README (README.md:85 and README.md:120, "the defaults behave like v3.3.3").
**Decision (the conservative option):** config.py is the user's own config file
(`--help` prints its path), so I keep `full` as the default and correct the
README, rather than silently changing what `solve.py` looks like.

## Bugs and risks

Verified:

1. **README claims Python 3.6+, but the code needs 3.7.**
   `subprocess.run(capture_output=True, text=True)` (utils.py:10) was added in
   3.7. On 3.6 every patchelf and eu-unstrip call would fail inside the
   `except Exception` and be reported as a tool error.
2. **Downloads have no timeout.** `urllib.request.urlopen(request)` (deb.py:23)
   can hang forever on a stalled connection.
3. **Python 3.14+ without the `zstandard` package needs the `zstd` binary.**
   requirements.txt:2 drops `zstandard` on 3.14 because "tarfile learned zstd".
   But deb.py:50-57 never uses the stdlib `compression.zstd`. It shells out to
   `zstd` instead, which `install_apt_dependencies.sh` does not install. Modern
   Ubuntu .debs use `data.tar.zst`, so the fetch then fails with
   `FileNotFoundError`. (It works on this machine because `zstandard` happens to
   be installed system-wide.)
4. **A `--manual-patch` re-run can pick the `./ld` symlink as the binary.**
   `is_ld` needs `ld-` in the name (core.py:39-41), so a file named `ld` counts
   as a binary (core.py:44). Entries are sorted, so for any binary named after
   "ld" (e.g. `vuln`), the second run detects `./ld` as the binary. The test
   added in phase 2 reproduces this.
5. **Any stderr output counts as a failure.** `run_command` (utils.py:7-15)
   returns stderr even when the exit code is 0. The callers then treat any
   stderr as failure: patchelf (core.py:179) and eu-unstrip (core.py:120).
   *Guess:* patchelf's non-fatal warnings would be reported as failed patches.
6. **`find_member` can pick a symlink entry** (deb.py:69-74). In a .deb, both
   `/lib64/ld-linux-x86-64.so.2` (an absolute symlink) and the real file share
   a basename. *Guess:* if the symlink comes first, `extractfile` raises
   `KeyError`, because tarfile resolves absolute link targets relative to the
   member's directory.
7. **Detection is Ubuntu-only** (version.py:9-12). Debian, Fedora and Arch
   glibcs, and musl, all end with the same message ("is the libc an Ubuntu
   glibc?", core.py:78). It doesn't say what was actually found.
8. **The `--use-patchelf` flag does nothing**, because its default is already
   `True` (pwninit.py:123). Harmless; kept for compatibility.
9. **The `"libc" in name` rule** (core.py:36) also matches `libcrypto.so.*` and
   `libcap.so.*`. Sorted order usually picks `libc.so.6` first. This is io12's
   rule, so it is kept.

## Security

* **Downloads (verified):** HTTPS to `launchpad.net` (config.py:14). TLS is the
  only integrity check: no checksum is compared, and nothing is cached, so
  every run downloads again.
* **Archive handling (verified safe):** files are pulled out with
  `extractfile()` and written to fixed paths (deb.py:87, pwnsrc.py:37,80). No
  member names are used as output paths, so there is no tar path traversal.
* **Memory:** the whole .deb sits in memory (deb.py:24), and the zstd output is
  capped at 2 GiB (deb.py:57). That is fine for glibc packages.
* **Binary patching:** both patchers write a copy, so the original binary is
  never modified. `--manual-patch` already checks the length (core.py:216-218)
  and writes the terminating NUL. It does not re-read the result to verify it.
  `unstrip_libc` overwrites the challenge libc in place (core.py:122), as io12
  does. Nothing is backed up.
* **The templates run what you point them at:** `solve.py` executes the binary.
  This is expected.

## Portability

* `templates/full.py:10` hardcodes `context.terminal = ["wt.exe", "wsl", "-d",
  "kali-linux"]`. It breaks on any other distro, on native Linux, and inside
  tmux or over SSH.
* `templates.get_templates_folder()` resolves `src/../templates` (templates.py:11).
  That only works from a checkout. There is no packaging (no pyproject or setup),
  so the tool runs only as `./pwninit.py` from the repo.
* Shebangs are `#!/usr/bin/python3` (pwninit.py:1, pwnsrc.py:1), so a
  venv-installed pyelftools is ignored unless you run it via `python3`.
* The fetch logic is x86 only (version.py:15). arm and aarch64 libcs are
  refused, with "architecture is not x86".

## Test gaps

No tests cover: `run()` as a whole, `fetch_ld`, `unstrip_libc`, `deb.download`
or `write_pkg_file` (even with a mocked download), `decompress`,
`patch_binary_patchelf`, `pwnsrc.extract_files`, `version.detect` arch
handling, or the error paths.

## README and code mismatches

| README | Code |
| --- | --- |
| "python 3.6+" (README.md:27) | needs 3.7 (utils.py:10) |
| "the defaults behave like v3.3.3" (README.md:120) and `default` "matches io12" (README.md:85) | the default template is `full` (config.py:5) |
| usage line `-t {default,static}` (README.md:47) | `full` also exists, and is the default |
| "binutils is not needed" | true, but `zstd` (or `zstandard`) is needed on 3.14+, see bug 3 |

*Guess, not verified against upstream:* io12's own template uses
`if args.DEBUG:` where `templates/default.py:13` has `if args.GDB:`. I left it
unchanged.

## Phase 2 decisions

All of these take the conservative option:

* Every new network feature is opt-in: `--docker`, `--cache`, `--verify`.
  Without these flags, a run makes the same requests as before. Debian support
  only activates on a Debian libc, which used to fail with an error.
* Minimum Python is set to **3.7**, the version the existing code really needs.
  It is documented and checked by a test that parses every file with
  `ast.parse(feature_version=(3, 7))`.
* Terminal auto-detection goes into the `full` template only. `default` stays
  identical to io12's stub.
* The Docker extraction runs `ldd` inside the image. Images without `ldd`
  (distroless, or `pwn.red/jail` with a chroot at `/srv`) fall back to
  well-known paths under `--docker-root`.

## Outcome (phase 2)

| Finding | Status |
| --- | --- |
| 1. Python 3.6 claim | README, and pyproject, now say 3.7+; enforced by `test_python37_syntax` |
| 2. no download timeout | fixed: 60 s timeout, plus clear HTTP/network errors |
| 3. zstd on 3.14 | fixed: uses `compression.zstd`, with a clear error if no zstd is available |
| 4. `./ld` picked as binary | fixed and tested (failed on the old code, verified) |
| 5. stderr counted as failure | fixed: only a non-zero exit counts |
| 6. symlink tar members | fixed: only regular files are matched; the live Debian run picked the real ld |
| 7. Ubuntu-only detection | Debian added; Fedora/Arch/musl get specific errors |
| 8. `--use-patchelf` no-op | kept, for compatibility |
| 9. `libc` substring rule | kept (io12 parity) |
| no integrity checks | opt-in `--verify`; snapshot.debian.org downloads are always verified |
| no cache | opt-in `--cache` |
| no packaging | `pyproject.toml`, tested with `uv tool install` on 3.13 and 3.14 |
| hardcoded terminal | `full` template auto-detects it |
| `-o` = input overwrote the original | now backed up as `.orig` (found while adding manual-patch safety) |
| no post-patch check | `--manual-patch` re-parses its output |

Skipped: aarch64/armhf support that would emit a qemu solve.py. Fetching for
those arches needs Ubuntu ports and Debian arch URL handling, ld names per
arch, and a different template. That is too much for an optional item, and
`version.detect` still refuses non-x86 with a clear message. Also skipped: a
checksec setup summary, since `pwn checksec <bin>` already does that, and the
libc version and distro are now logged.
