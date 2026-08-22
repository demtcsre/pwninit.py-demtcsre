#!/usr/bin/env python3
"""Self-check. Run: python3 test_pwninit.py

No network, no framework. The gcc-dependent end-to-end patch test skips itself
if gcc is missing.
"""

import os
import shutil
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from src import config
from src import core
from src import deb
from src import templates
from src import version


def test_version_string():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "libc")
        with open(path, "wb") as f:
            f.write(b"junk\x00GNU C Library (Ubuntu GLIBC 2.31-0ubuntu9.9) stable\x00")
        assert version.get_libc_version_string(path) == "2.31-0ubuntu9.9"

        with open(path, "wb") as f:
            f.write(b"GNU C Library (Ubuntu EGLIBC 2.19-0ubuntu6.14) stable")
        assert version.get_libc_version_string(path) == "2.19-0ubuntu6.14"

        with open(path, "wb") as f:
            f.write(b"not a libc")
        assert version.get_libc_version_string(path) is None


def test_libc_version():
    v = version.LibcVersion("2.31-0ubuntu9.9", arch="amd64")
    assert v.string_short == "2.31"
    assert str(v) == "2.31-0ubuntu9.9_amd64"
    assert v.libc_debname == "libc6_2.31-0ubuntu9.9_amd64.deb"
    assert v.libc_dbg_debname == "libc6-dbg_2.31-0ubuntu9.9_amd64.deb"
    assert v.libc_src_debname == "glibc-source_2.31-0ubuntu9.9_all.deb"
    assert v.is_supported
    assert not version.LibcVersion("2.35-0ubuntu3", arch="arm64").is_supported


def test_ld_name():
    """<2.34 ships ld-<ver>.so; 2.34+ only the runtime name. Both save as ld-<ver>.so."""
    old = version.LibcVersion("2.31-0ubuntu9.9", arch="amd64")
    assert old.ld_name == "ld-2.31.so"
    assert old.ld_out_name == "ld-2.31.so"

    new = version.LibcVersion("2.35-0ubuntu3", arch="amd64")
    assert new.ld_name == "ld-linux-x86-64.so.2"
    assert new.ld_out_name == "ld-2.35.so"

    new32 = version.LibcVersion("2.35-0ubuntu3", arch="i386")
    assert new32.ld_name == "ld-linux.so.2"

    # 2.9 must not sort after 2.34 the way a string compare would
    assert version.LibcVersion("2.9-4ubuntu6", arch="i386").ld_name == "ld-2.9.so"


def _ar(members):
    out = b"!<arch>\n"
    for name, body in members:
        out += name.ljust(16).encode() + b" " * 32
        out += str(len(body)).ljust(10).encode() + b"`\n"
        out += body + (b"\n" if len(body) % 2 else b"")  # 2-byte alignment
    return out


def test_ar_members():
    archive = _ar([("debian-binary", b"2.0\n"), ("control.tar.xz", b"odd"),
                   ("data.tar.zst", b"payload!")])
    assert list(deb.ar_members(archive)) == [
        ("debian-binary", b"2.0\n"),
        ("control.tar.xz", b"odd"),
        ("data.tar.zst", b"payload!"),
    ]
    try:
        list(deb.ar_members(b"nope"))
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError")


def test_get_lib_name():
    assert core.get_lib_name("/lib64/ld-linux-x86-64.so.2") == "ld"
    assert core.get_lib_name("ld-2.31.so") == "ld"
    assert core.get_lib_name("libc.so.6") == "libc"
    assert core.get_lib_name("libc-2.31.so") == "libc"
    assert core.get_lib_name("libcrypto.so.1.1") == "libcrypto"  # not the libc
    assert core.get_lib_name("libseccomp.so.2") == "libseccomp"


def test_detection_rules():
    assert core.is_libc.__doc__ and core.is_ld.__doc__
    with tempfile.TemporaryDirectory() as tmp:
        cwd = os.getcwd()
        os.chdir(tmp)
        try:
            for name in ("chall", "libc.so.6", "ld-2.31.so", "notelf.txt"):
                with open(name, "wb") as f:
                    f.write(b"\x7fELF" if name != "notelf.txt" else b"text")
            binary, libraries = core.find_binaries()
            assert binary == os.path.join(".", "chall"), binary
            assert libraries["libc"] == os.path.join(".", "libc.so.6")
            assert libraries["ld"] == os.path.join(".", "ld-2.31.so")

            # a re-run must keep the original, not the _patched copy
            with open("chall_patched", "wb") as f:
                f.write(b"\x7fELF")
            binary, _ = core.find_binaries()
            assert binary == os.path.join(".", "chall"), binary
        finally:
            os.chdir(cwd)


def _names():
    return {"bin": config.TEMPLATE_BINARY_NAME,
            "libc": config.TEMPLATE_LIBC_NAME,
            "ld": config.TEMPLATE_LD_NAME}


def test_templates():
    assert "default" in templates.get_available_templates()
    assert "static" in templates.get_available_templates()

    libraries = {"libc": "./libc.so.6", "ld": "./ld-2.31.so"}
    bindings = core.make_bindings("./chall_patched", libraries, _names())
    assert bindings == ('exe = ELF("./chall_patched")\n'
                        'libc = ELF("./libc.so.6")\n'
                        'ld = ELF("./ld-2.31.so")')

    stub = templates.fill(templates.get_template("default"), {
        "bindings": bindings, "proc_args": "[exe.path]", "bin_name": "exe"})
    assert 'exe = ELF("./chall_patched")' in stub
    assert "process([exe.path])" in stub
    assert "context.binary = exe" in stub
    assert "{" not in stub.split("def conn")[0]  # every field substituted

    # static challenge: no libc/ld bindings
    assert core.make_bindings("./chall", {}, _names()) == 'exe = ELF("./chall")'

    # a template's own braces must survive
    filled = templates.fill('{bindings}\nprint(f"{bin_name} {x!r}")\n',
                            {"bindings": "b", "proc_args": "p", "bin_name": "elf"})
    assert filled == 'b\nprint(f"elf {x!r}")\n'


def test_full_template():
    assert "full" in templates.get_available_templates()
    fields = {"bindings": 'exe = ELF("./chall_patched")', "proc_args": "[exe.path]",
              "bin_name": "exe", "libc_name": "libc", "ld_name": "ld"}
    stub = templates.fill(templates.get_template("full"), fields)

    # every placeholder gone, and it must still be valid python
    assert not templates.FIELD_RE.search(stub)
    compile(stub, "full", "exec")

    # the libc/ld lookups follow --template-libc-name / --template-ld-name
    assert 'globals().get("libc")' in stub
    renamed = templates.fill(templates.get_template("full"),
                             dict(fields, libc_name="LIBC", ld_name="LD"))
    assert 'globals().get("LIBC")' in renamed

    # the template's own braces are left alone (no {{ }} escaping needed)
    assert '{"SHELL": "/bin/sh"}' in stub
    assert 'f"{name} = {value:#x}"' in stub


def test_manual_patch_end_to_end():
    """The point of manual patching: rewrite the strings, move nothing."""
    if not shutil.which("gcc"):
        print("  skipped (no gcc)")
        return

    with tempfile.TemporaryDirectory() as tmp:
        cwd = os.getcwd()
        os.chdir(tmp)
        try:
            with open("c.c", "w") as f:
                f.write("int main(void){return 0;}\n")
            subprocess.run(["gcc", "c.c", "-o", "chall"], check=True)
            for name in ("libc.so.6", "ld-2.31.so"):
                open(name, "wb").close()

            libraries = {"libc": "./libc.so.6", "ld": "./ld-2.31.so"}
            before = open("chall", "rb").read()
            patched = core.patch_binary("./chall", libraries)
            after = open(patched, "rb").read()

            assert len(after) == len(before), "manual patch must not resize the binary"
            with open(patched, "rb") as f:
                elf = ELFFile(f)
                interp = next(s.get_interp_name() for s in elf.iter_segments()
                              if s.header["p_type"] == "PT_INTERP")
                needed = [t.needed for t in
                          elf.get_section_by_name(".dynamic").iter_tags("DT_NEEDED")]
            assert interp == "./ld", interp
            assert "./libc" in needed, needed
            assert os.path.realpath("./ld") == os.path.realpath("./ld-2.31.so")
            assert os.path.realpath("./libc") == os.path.realpath("./libc.so.6")
        finally:
            os.chdir(cwd)


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            print(name)
            fn()
    print("\nok")
