# pwninit.py

A tool for initialization of ctf pwn challenges, based on
[io12/pwninit](https://github.com/io12/pwninit).

This is [sasha-999/pwninit.py](https://github.com/sasha-999/pwninit.py) implementing
what [io12/pwninit](https://github.com/io12/pwninit) **v3.3.3**.

## Features

* Sets the binary executable.
* Detects the libc version from the Ubuntu or Debian version string baked into
  the libc. Other glibc builds and musl are refused, with a message naming what
  was found.
* Downloads the matching interpreter (from Launchpad for Ubuntu; from
  deb.debian.org or snapshot.debian.org for Debian) and saves it as `ld-<version>.so`.
* Downloads debug symbols from `libc6-dbg` and unstrips the libc with `eu-unstrip`.
* Patches a copy of the binary with `patchelf`, or manually with `--manual-patch`.
* Writes a `solve.py` from a customizable template.
* `pwnsrc.py` fetches the glibc source code for better debugging.
* Supports Ubuntu and Debian glibc, i386 and amd64.
* Opt-in: pulls the libc and linker out of the challenge's Docker image
  (`--docker`), caches downloads (`--cache`), and checks them against the
  distro's published checksums (`--verify`).

## Install dependencies

```bash
./install_apt_dependencies.sh
uv tool install .            # gives you `pwninit` and `pwnsrc` on PATH
# or, to run from the checkout:
pip3 install -r requirements.txt
```

Requires python 3.7+ (`subprocess.run(capture_output=...)`), `patchelf` and
`elfutils`. `.deb` archives are unpacked in process, so binutils is not needed.
Ubuntu's newer packages are zstd-compressed: python 3.14+ handles them itself;
older pythons use the `zstandard` module that the requirements install.
`--docker` needs `docker`.

The package installs top-level `src` and `templates` packages. That's fine
in the isolated environment `uv tool install` creates, but avoid installing
it into a shared environment.

## Usage

### `pwninit.py`

Run `pwninit.py` inside the folder containing the binary (and the libraries, if
they were provided) and it will find them automatically. Detection follows
pwninit's rules: any ELF whose name contains `libc` is the libc, any ELF whose
name contains `ld-` is the linker, and any other ELF is the binary. You can also
name them explicitly with `-b/--bin`, `--libc` and `--ld`.

```
usage: pwninit.py [-h] [-b BINARY] [--libc LIBC] [--ld LD]
                  [--template-path TEMPLATE_PATH]
                  [--template-bin-name TEMPLATE_BIN_NAME]
                  [--template-libc-name TEMPLATE_LIBC_NAME]
                  [--template-ld-name TEMPLATE_LD_NAME] [--no-patch-bin]
                  [--no-template] [-nu] [--use-patchelf] [--manual-patch]
                  [-t {default,full,static}] [-o OUTPUT] [--cache] [--verify]
                  [--docker [DOCKERFILE]] [--docker-root DOCKER_ROOT]
```

The patched binary is written to `<binary>_patched` unless `-o` says otherwise.
The original is never modified. If `-o` names the binary itself, a copy is kept
as `<binary>.orig` first.

### Docker (`--docker`)

```bash
pwninit --docker                 # builds ./Dockerfile
pwninit --docker deploy/Dockerfile --docker-root /srv   # pwn.red/jail style
```

This builds the image (the Dockerfile's own folder is the build context), runs
`ldd /bin/sh` inside it (with `--network none`) to find the libc and the loader,
and copies them out with `docker create` + `docker cp -L`. The normal flow then
picks them up. If the image has no `ldd`, or `--docker-root` isn't `/`, it tries
well-known paths under the root instead. Files already present are never
overwritten. Any failure is a warning, and the run continues with whatever is
in the folder. **Building runs the Dockerfile's `RUN` steps**, so only use it on
Dockerfiles you'd build anyway.

### Downloads: `--cache` and `--verify`

* `--cache` keeps every downloaded `.deb` in `$XDG_CACHE_HOME/pwninit`
  (`~/.cache/pwninit`) and reuses it.
* `--verify` checks each `.deb` against the checksum its distro publishes: the
  sha256 from the Launchpad API, or the sha1 from snapshot.debian.org. It
  refuses a package on mismatch, and also when no checksum can be found.
  Cached files are checked too.

Both are off by default, so a plain run makes the same requests io12 does.
Turn either on permanently with `CACHE`/`VERIFY` in `src/config.py`. Debian
packages fetched from snapshot.debian.org (versions no longer in the pools) are
always checked against its sha1.

### Patching modes

By default the binary is patched the way `io12/pwninit` does it: `libc.so.6` is
symlinked to the challenge libc, the binary is copied, and `patchelf` sets the
copy's `RPATH` to the libc's folder and its interpreter to the linker. `patchelf`
is run once per option, because doing both at once breaks offsets and symbols
([io12/pwninit#297](https://github.com/io12/pwninit/issues/297)).

`--manual-patch` instead overwrites the `PT_INTERP` and `DT_NEEDED` strings in
place with shorter ones (`./libc`, `./ld`) and symlinks those names to the real
files. Nothing is relocated, so the patched binary is byte-for-byte the same size
and layout as the original — useful when you're exploiting something that cares
about where things sit in memory. A replacement that would be longer than the
original string is skipped. Afterwards the patched binary is parsed again to
check that every rewritten string reads back.

### `pwnsrc.py`

Downloads the `glibc-source` package matching the libc, saving
`glibc-source-<version>.tar.xz`. Pass `-f/--files` to extract individual source
files into the current folder so gdb can step through them.

```bash
./pwnsrc.py
./pwnsrc.py -f malloc.c
```

### Templates

Solve script templates live in `templates/`, chosen with `-t/--template`, or
supply any file with `--template-path`.

| Template | For |
| --- | --- |
| `default` | pwninit's own stub — minimal, matches io12 exactly |
| `static` | statically linked challenges |
| `full` | batteries included: io shorthands, leak logging, gdbscript. **This is the default** (`DEFAULT_TEMPLATE` in `src/config.py`); set it to `"default"` for io12's exact output |

On top of the binary/libc/ld bindings, `full` gives you:

* `s/sl/sa/sla` and `r/rl/ru/rn` shorthands for `p.send`, `p.recvline` and so on,
  so no more `p.sendlineafter`. They look up `p` on every call, so they keep
  working after a reconnect (`p = start()`).
* `logx(libc=libc, heap=heap)` — prints addresses in hex and warns when one
  isn't page-aligned, which is how a wrong offset usually shows up.
* `ua()` to unpack a leak of any length, `se()` to bytes-ify, `cyc()`/`cyc_find()`
  sized from `context.bytes`.
* `start()` switching between local and remote on `args.LOCAL`, with `gdbscript`
  wired into both `gdb.debug` and `gdb.attach`.
* `EXE=./other` on the command line swaps the binary at run time.
* With no challenge libc, `libc` falls back to the libc the binary loads on
  your system (`exe.libc`).
* No name it defines shadows a python builtin, a stdlib module, or anything
  `from pwn import *` provides. A test checks this, and pwninit warns if a
  `--template-*-name` you pass would shadow one.
* `context.terminal` picked for you: `$PWNINIT_TERMINAL` if set (e.g.
  `PWNINIT_TERMINAL="kitty -e"`), else a tmux split inside tmux, else Windows
  Terminal on the current WSL distro (`$WSL_DISTRO_NAME`), else pwntools' own
  choice.
* `context.gdb_binary = "pwndbg"` when `pwndbg` is on `PATH`.

Paste the challenge's netcat line straight over the `_, host, port = "nc host 1337".split()`
line and remote mode is configured.

Five placeholders are substituted:

| Placeholder | Becomes |
| --- | --- |
| `{bindings}` | the `ELF(...)` lines for the binary, libc and linker |
| `{bin_name}` | the binary's variable name (`--template-bin-name`, default `exe`) |
| `{libc_name}` | the libc's variable name (default `libc`) |
| `{ld_name}` | the linker's variable name (default `ld`) |
| `{proc_args}` | the argument list for pwntools' `process()` |

Nothing else is substituted, so a template may contain braces of its own
(f-strings, dicts, gdbscript blocks) without escaping them.

## Differences from io12/pwninit

Additions, all opt-in — apart from the template, the defaults behave like v3.3.3:

* The default template is `full`, not io12's stub (see Templates).
* Debian glibc is supported; io12 only handles Ubuntu.
* `--docker`/`--docker-root`, `--cache`, `--verify` (see above).
* `--manual-patch` patches without moving sections.
* `-t/--template` picks a named template from `templates/`.
* `-o/--output` chooses where the patched binary goes.
* `-nu/--no-unstrip` skips unstripping.
* Directory entries are scanned in sorted order, so re-running picks `chall`
  rather than `chall_patched`.
* `pwnsrc.py`, for glibc source.

## Testing

```bash
python3 test_pwninit.py
```

No network, no Docker, no framework: downloads and `docker` are mocked. The
gcc end-to-end patch test skips itself without gcc or off Linux. Tested on
python 3.13 and 3.14 (Kali) and 3.15 (Windows). [REVIEW.md](REVIEW.md) records
the review behind these changes.

## License

MIT. The file tree and `pwnsrc.py` derive from
[sasha-999/pwninit.py](https://github.com/sasha-999/pwninit.py); the behaviour
derives from [io12/pwninit](https://github.com/io12/pwninit).
