# pwninit.py

A tool for initialization of ctf pwn challenges, based on
[io12/pwninit](https://github.com/io12/pwninit).

This is [sasha-999/pwninit.py](https://github.com/sasha-999/pwninit.py) implementing
what [io12/pwninit](https://github.com/io12/pwninit) **v3.3.3**.

## Features

* Sets the binary executable.
* Detects the libc version from the Ubuntu version string baked into the libc.
* Downloads the matching interpreter from Launchpad and saves it as `ld-<version>.so`.
* Downloads debug symbols from `libc6-dbg` and unstrips the libc with `eu-unstrip`.
* Patches a copy of the binary with `patchelf`, or manually with `--manual-patch`.
* Writes a `solve.py` from a customizable template.
* `pwnsrc.py` fetches the glibc source code for better debugging.
* Supports Ubuntu glibc, i386 and amd64.

## Install dependencies

```bash
./install_apt_dependencies.sh
pip3 install -r requirements.txt
```

Requires python 3.6+, `patchelf` and `elfutils`. `.deb` archives are unpacked in
process, so binutils is not needed.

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
                  [-t {default,static}] [-o OUTPUT]
```

The patched binary is written to `<binary>_patched` unless `-o` says otherwise.
The original is never modified.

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
about where things sit in memory.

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
| `full` | batteries included: io shorthands, leak logging, gdbscript |

`full` is a port of [adamrayyana/pwninit.py](https://github.com/adamrayyana/pwninit.py)'s
`new.py`. On top of the binary/libc/ld bindings it gives you:

* `s/sl/sa/sla` and `r/rl/ru/rn` bound to the process, so no more `p.sendlineafter`.
* `logx(libc=libc, heap=heap)` — prints addresses in hex and warns when one
  isn't page-aligned, which is how a wrong offset usually shows up.
* `ua()` to unpack a leak of any length, `se()` to bytes-ify, `cyc()`/`cyc_find()`
  sized from `context.bytes`.
* `start()` switching between local and remote on `args.LOCAL`, with `gdbscript`
  wired into both `gdb.debug` and `gdb.attach`.
* `context.terminal` set to `wt.exe wsl -d kali-linux`, so gdb opens a Windows
  Terminal on the right distro.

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

Additions, all opt-in — the defaults behave like v3.3.3:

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

## License

MIT. The file tree and `pwnsrc.py` derive from
[sasha-999/pwninit.py](https://github.com/sasha-999/pwninit.py); the behaviour
derives from [io12/pwninit](https://github.com/io12/pwninit).
