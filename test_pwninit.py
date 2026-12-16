#!/usr/bin/env python3
"""Self-check. Run: python3 test_pwninit.py

No network, no framework. The gcc-dependent end-to-end patch test skips itself
if gcc is missing.
"""

import os
import shutil
import io
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
from unittest import mock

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
    if not shutil.which("gcc") or not sys.platform.startswith("linux"):
        print("  skipped (needs gcc on linux)")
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
            assert core.verify_manual_patch(patched, ["./ld", "./libc"])
            assert not core.verify_manual_patch(patched, ["./nope"])

            # -o onto the input itself keeps the original as .orig
            core.patch_binary("./chall", libraries, output="./chall")
            assert open("chall.orig", "rb").read() == before
        finally:
            os.chdir(cwd)


def _tar(entries):
    """entries: [(name, bytes)] for files, [(name, None, target)] for symlinks."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for entry in entries:
            info = tarfile.TarInfo(entry[0])
            if entry[1] is None:
                info.type, info.linkname = tarfile.SYMTYPE, entry[2]
                tar.addfile(info)
            else:
                info.size = len(entry[1])
                tar.addfile(info, io.BytesIO(entry[1]))
    return buf.getvalue()


def _deb(entries):
    return _ar([("debian-binary", b"2.0\n"), ("data.tar.gz",
                __import__("gzip").compress(_tar(entries)))])


def test_find_member_skips_symlinks():
    deb_bytes = _deb([
        ("./lib64/ld-linux-x86-64.so.2", None, "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
        ("./lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", b"\x7fELFreal"),
    ])
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "ld")
        with mock.patch.object(deb, "download", return_value=deb_bytes):
            found = deb.write_pkg_file(["http://x/y.deb"], ["ld-linux-x86-64.so.2"], out)
        assert found == "./lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", found
        assert open(out, "rb").read() == b"\x7fELFreal"


def test_decompress():
    assert deb.decompress("data.tar.xz", __import__("lzma").compress(b"hi")) == b"hi"
    try:
        from compression import zstd
    except ImportError:
        try:
            import zstandard
        except ImportError:
            print("  skipped zstd (no zstd module)")
            return
        blob = zstandard.ZstdCompressor().compress(b"hi")
    else:
        blob = zstd.compress(b"hi")
    assert deb.decompress("data.tar.zst", blob) == b"hi"


def test_download_errors():
    err = urllib.error.HTTPError("u", 404, "nf", {}, None)
    with mock.patch("urllib.request.urlopen", side_effect=err):
        try:
            deb.download("https://example.invalid/x.deb")
        except RuntimeError as exception:
            assert "HTTP 404" in str(exception) and "x.deb" in str(exception)
        else:
            raise AssertionError("expected RuntimeError")


def test_run_command():
    from src import utils
    ok = mock.Mock(returncode=0, stdout="out", stderr="warning: harmless")
    with mock.patch("subprocess.run", return_value=ok):
        assert utils.run_command("patchelf", []) == ("out", "")
    bad = mock.Mock(returncode=1, stdout="", stderr="")
    with mock.patch("subprocess.run", return_value=bad):
        assert utils.run_command("patchelf", [])[1] == "exited with status 1"


def test_rerun_ignores_ld_symlink():
    """--manual-patch leaves ./ld behind; it must not become the binary."""
    with tempfile.TemporaryDirectory() as tmp:
        for name in ("vuln", "ld", "libc.so.6"):
            with open(os.path.join(tmp, name), "wb") as f:
                f.write(b"\x7fELF")
        binary, _ = core.find_binaries(folder=tmp)
        assert binary == os.path.join(tmp, "vuln"), binary


LDD_OUTPUT = """\tlinux-vdso.so.1 (0x00007ffc5a9e2000)
\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f2b1c600000)
\t/lib64/ld-linux-x86-64.so.2 (0x00007f2b1c8d1000)
"""


def test_docker_parse_ldd():
    from src import docker
    assert docker.parse_ldd(LDD_OUTPUT) == {
        "libc": "/lib/x86_64-linux-gnu/libc.so.6",
        "ld": "/lib64/ld-linux-x86-64.so.2"}
    assert docker.parse_ldd("\tnot a dynamic executable\n") == {}


def _fake_docker(calls, fail_ldd=False, existing=()):
    """A stand-in for utils.run_command("docker", ...) that records calls."""
    def run(cmd, args, cwd=None):
        assert cmd == "docker"
        calls.append(args)
        if args[0] == "build":
            return "sha256:abc\n", ""
        if args[0] == "run":
            return ("", "exec: ldd: not found") if fail_ldd else (LDD_OUTPUT, "")
        if args[0] == "create":
            return "cid\n", ""
        if args[0] == "cp":
            source = args[2].split(":", 1)[1]
            if source not in existing:
                return "", "Could not find the file"
            with open(args[3], "wb") as f:
                f.write(b"\x7fELF")
        return "", ""
    return run


def test_docker_fetch_libraries():
    from src import docker, utils
    with tempfile.TemporaryDirectory() as tmp:
        calls = []
        existing = ("/lib/x86_64-linux-gnu/libc.so.6", "/lib64/ld-linux-x86-64.so.2")
        with mock.patch.object(utils, "run_command", _fake_docker(calls, existing=existing)):
            got = docker.fetch_libraries(os.path.join(tmp, "Dockerfile"), folder=tmp)
        assert got == {"libc": os.path.join(tmp, "libc.so.6"),
                       "ld": os.path.join(tmp, "ld-linux-x86-64.so.2")}, got
        assert calls[0][:3] == ["build", "-q", "-f"]
        assert ["cp", "-L", "cid:/lib/x86_64-linux-gnu/libc.so.6",
                os.path.join(tmp, "libc.so.6")] in calls
        assert calls[-1] == ["rm", "-f", "cid"]  # container always cleaned up

        # the normal flow then picks the extracted files up
        _, libraries = core.find_binaries(folder=tmp)
        assert set(libraries) == {"libc", "ld"}

        # a second run must not overwrite what is there
        calls.clear()
        with mock.patch.object(utils, "run_command", _fake_docker(calls, existing=existing)):
            docker.fetch_libraries("Dockerfile", folder=tmp)
        assert not any(call[0] == "cp" for call in calls)


def test_docker_jail_root_fallback():
    """No ldd in the image: fall back to well-known paths under --docker-root."""
    from src import docker, utils
    with tempfile.TemporaryDirectory() as tmp:
        calls = []
        existing = ("/srv/lib/x86_64-linux-gnu/libc.so.6", "/srv/lib64/ld-linux-x86-64.so.2")
        with mock.patch.object(utils, "run_command",
                               _fake_docker(calls, fail_ldd=True, existing=existing)):
            got = docker.fetch_libraries("Dockerfile", root="/srv", folder=tmp)
        assert set(got) == {"libc", "ld"}, got
        assert not any(call[0] == "run" for call in calls)  # root != / skips ldd


def test_docker_build_failure_is_a_warning():
    from src import docker, utils
    with mock.patch.object(utils, "run_command", return_value=("", "no such file")):
        assert docker.fetch_libraries("Dockerfile") == {}


def test_distro_detection():
    v, d = version.find_version(b"x\0GNU C Library (Debian GLIBC 2.36-9+deb12u4) stable")
    assert (v, d) == ("2.36-9+deb12u4", "debian")
    assert version.find_version(b"GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3) s")[1] == "ubuntu"

    fedora = version.explain_unknown(b"GNU C Library (GNU libc) stable release")
    assert "unsupported glibc build" in fedora and "GNU libc" in fedora
    assert "musl" in version.explain_unknown(b"\0musl libc (x86_64)\nVersion 1.2.4")
    assert "is it a libc" in version.explain_unknown(b"random")


def test_debian_urls():
    v = version.LibcVersion("2.36-9+deb12u4", arch="amd64", distro="debian")
    assert v.get_libc_pkgurls() == [
        "https://deb.debian.org/debian/pool/main/g/glibc/libc6_2.36-9+deb12u4_amd64.deb",
        "https://deb.debian.org/debian-security/pool/updates/main/g/glibc/"
        "libc6_2.36-9+deb12u4_amd64.deb"]
    assert v.ld_name == "ld-linux-x86-64.so.2" and v.ld_out_name == "ld-2.36.so"
    # ubuntu is unchanged: one launchpad url
    u = version.LibcVersion("2.35-0ubuntu3", arch="amd64")
    assert u.get_libc_pkgurls() == [
        "https://launchpad.net/ubuntu/+archive/primary/+files/libc6_2.35-0ubuntu3_amd64.deb"]


def _fake_net(responses):
    """download() stand-in: url -> bytes, or an Exception to raise; records urls."""
    seen = []
    def download(url):
        seen.append(url)
        result = responses.get(url, RuntimeError(f"HTTP 404 {url}"))
        if isinstance(result, Exception):
            raise result
        return result
    return download, seen


def test_debian_snapshot_fallback():
    import hashlib, json
    v = version.LibcVersion("2.31-13+deb11u5", arch="amd64", distro="debian")
    body = b"!<arch>\nold deb"
    sha1 = hashlib.sha1(body).hexdigest()
    api = ("https://snapshot.debian.org/mr/binary/libc6/2.31-13%2Bdeb11u5/"
           "binfiles?fileinfo=1")
    meta = json.dumps({"fileinfo": {sha1: [{"name": "libc6_2.31-13+deb11u5_amd64.deb"}],
                                    "0" * 40: [{"name": "libc6_2.31-13+deb11u5_i386.deb"}]}})
    download, seen = _fake_net({api: meta.encode(),
                                f"https://snapshot.debian.org/file/{sha1}": body})
    with mock.patch.object(deb, "download", download):
        assert deb.fetch(v.get_libc_pkgurls()) == body
    assert len(seen) == 4  # both pools 404, then the api, then the file

    # a tampered snapshot file is refused
    download, _ = _fake_net({api: meta.encode(),
                             f"https://snapshot.debian.org/file/{sha1}": b"evil"})
    with mock.patch.object(deb, "download", download):
        try:
            deb.fetch(v.get_libc_pkgurls())
        except RuntimeError as exception:
            assert "sha1 mismatch" in str(exception)
        else:
            raise AssertionError("expected sha1 mismatch")

    # ubuntu never touches snapshot.debian.org, and the error names the url
    download, seen = _fake_net({})
    with mock.patch.object(deb, "download", download):
        try:
            deb.fetch(version.LibcVersion("2.35-0ubuntu3", arch="amd64").get_libc_pkgurls())
        except RuntimeError as exception:
            assert "launchpad.net" in str(exception)
    assert len(seen) == 1


def _terminal_for(env, which=None):
    """Run full.py's terminal block against a stub context."""
    source = templates.get_template("full")
    block = source[source.index("# where gdb opens"):source.index("libc = globals()")]

    class Context:
        terminal = None
        gdb_binary = "gdb"
    scope = {"os": mock.Mock(environ=env), "shlex": __import__("shlex"),
             "shutil": mock.Mock(which=lambda name: which), "context": Context()}
    exec(block, scope)
    return scope["context"]


def test_full_template_terminal():
    assert _terminal_for({}).terminal is None  # pwntools decides
    assert _terminal_for({"TMUX": "/tmp/tmux-1000/default,1,0"}).terminal == [
        "tmux", "splitw", "-h"]
    assert _terminal_for({"WSL_DISTRO_NAME": "Ubuntu"}).terminal == [
        "wt.exe", "wsl", "-d", "Ubuntu"]
    # tmux inside WSL: stay in tmux
    assert _terminal_for({"TMUX": "x", "WSL_DISTRO_NAME": "kali-linux"}).terminal[0] == "tmux"
    assert _terminal_for({"PWNINIT_TERMINAL": "kitty -e", "TMUX": "x"}).terminal == [
        "kitty", "-e"]
    assert _terminal_for({}, which="/usr/local/bin/pwndbg").gdb_binary == "pwndbg"
    assert _terminal_for({}).gdb_binary == "gdb"
    assert "kali-linux" not in templates.get_template("full")


LP = "https://api.launchpad.net/devel/ubuntu/+archive/primary"
LP_QUERY = (LP + "?ws.op=getPublishedBinaries&binary_name=libc6&"
            "version=2.35-0ubuntu3&exact_match=true")
DEB_URL = "https://launchpad.net/ubuntu/+archive/primary/+files/libc6_2.35-0ubuntu3_amd64.deb"


def _launchpad(body, sha256):
    import json
    pub = LP + "/+binarypub/2"
    return {
        LP_QUERY: json.dumps({"entries": [
            {"self_link": LP + "/+binarypub/1",
             "distro_arch_series_link": "https://api.launchpad.net/devel/ubuntu/jammy/i386"},
            {"self_link": pub,
             "distro_arch_series_link": "https://api.launchpad.net/devel/ubuntu/jammy/amd64"},
        ]}).encode(),
        pub + "?ws.op=binaryFileUrls&include_meta=true": json.dumps(
            [{"url": DEB_URL, "sha256": sha256}]).encode(),
        DEB_URL: body,
    }


def test_verify_ubuntu():
    import hashlib
    body = b"!<arch>\nreal deb"
    good = hashlib.sha256(body).hexdigest()
    download, seen = _fake_net(_launchpad(body, good))
    with mock.patch.object(deb, "download", download), \
            mock.patch.object(deb, "VERIFY", True):
        assert deb.fetch([DEB_URL]) == body
    assert LP + "/+binarypub/1?ws.op=binaryFileUrls&include_meta=true" not in seen  # i386 skipped

    download, _ = _fake_net(_launchpad(b"tampered", good))
    with mock.patch.object(deb, "download", download), \
            mock.patch.object(deb, "VERIFY", True):
        try:
            deb.fetch([DEB_URL])
        except RuntimeError as exception:
            assert "sha256 mismatch" in str(exception)
        else:
            raise AssertionError("expected sha256 mismatch")

    # no published checksum: fail closed, before downloading the package
    download, seen = _fake_net({DEB_URL: body})
    with mock.patch.object(deb, "download", download), \
            mock.patch.object(deb, "VERIFY", True):
        try:
            deb.fetch([DEB_URL])
        except RuntimeError as exception:
            assert "no published checksum" in str(exception)
        else:
            raise AssertionError("expected a refusal")
    assert DEB_URL not in seen

    # without --verify nothing extra is requested (io12 behaviour)
    download, seen = _fake_net({DEB_URL: body})
    with mock.patch.object(deb, "download", download):
        assert deb.fetch([DEB_URL]) == body
    assert seen == [DEB_URL]


def test_cache():
    import hashlib
    body = b"!<arch>\ncached deb"
    with tempfile.TemporaryDirectory() as tmp:
        cache = os.path.join(tmp, "pwninit")
        download, seen = _fake_net({DEB_URL: body})
        with mock.patch.object(deb, "download", download), \
                mock.patch.object(deb, "CACHE_DIR", cache):
            assert deb.fetch([DEB_URL]) == body
            assert deb.fetch([DEB_URL]) == body
        assert seen == [DEB_URL]  # second fetch came from the cache
        assert os.listdir(cache) == ["libc6_2.35-0ubuntu3_amd64.deb"]  # no .part left

        # a corrupted cache entry is caught by --verify
        with open(os.path.join(cache, "libc6_2.35-0ubuntu3_amd64.deb"), "wb") as f:
            f.write(b"corrupt")
        download, _ = _fake_net(_launchpad(body, hashlib.sha256(body).hexdigest()))
        with mock.patch.object(deb, "download", download), \
                mock.patch.object(deb, "CACHE_DIR", cache), \
                mock.patch.object(deb, "VERIFY", True):
            try:
                deb.fetch([DEB_URL])
            except RuntimeError as exception:
                assert "Delete the cached file" in str(exception)
            else:
                raise AssertionError("expected a refusal")

    with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": "/x"}):
        assert deb.default_cache_dir() == os.path.join("/x", "pwninit")


def test_python37_syntax():
    """README/pyproject promise 3.7+: no newer syntax may creep in."""
    import ast
    here = os.path.dirname(os.path.abspath(__file__))
    for folder in (here, os.path.join(here, "src")):
        for name in os.listdir(folder):
            if name.endswith(".py"):
                path = os.path.join(folder, name)
                with open(path) as f:
                    ast.parse(f.read(), path, feature_version=(3, 7))


def test_cli_parses():
    import pwninit
    with mock.patch.object(pwninit, "run") as run:
        pwninit.main(["--docker", "--docker-root", "/srv", "--cache", "--verify", "-t", "default"])
    args = run.call_args[0][0]
    assert (args.docker, args.docker_root, args.cache, args.verify) == (
        "Dockerfile", "/srv", True, True)
    with mock.patch.object(pwninit, "run") as run:
        pwninit.main([])
    args = run.call_args[0][0]
    # defaults: nothing opt-in switched on
    assert (args.docker, args.cache, args.verify, args.manual_patch) == (None, False, False, False)


def test_backup_if_same():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "chall")
        with open(path, "wb") as f:
            f.write(b"original")
        core.backup_if_same(path, path + "_patched")  # different file: no backup
        assert not os.path.exists(path + ".orig")
        core.backup_if_same(path, path)
        assert open(path + ".orig", "rb").read() == b"original"


def _filled(name):
    return templates.fill(templates.get_template(name), {
        "bindings": 'exe = ELF("./chall")\nlibc = ELF("./libc.so.6")',
        "proc_args": "[exe.path]", "bin_name": "exe", "libc_name": "libc", "ld_name": "ld"})


def test_template_names_shadow_nothing():
    """No name a template defines may hide a builtin, a stdlib module or pwntools."""
    import ast, builtins
    reserved = set(dir(builtins)) | set(getattr(sys, "stdlib_module_names", ()))
    try:
        scope = {}
        exec("from pwn import *", scope)
        reserved |= set(scope)
    except ImportError:
        print("  pwntools not installed, checked builtins/stdlib only")
    for name in templates.get_available_templates():
        tree = ast.parse(_filled(name))
        imported = {alias.asname or alias.name for node in ast.walk(tree)
                    if isinstance(node, ast.Import) for alias in node.names}
        defined = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                defined.add(node.name)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                defined.add(node.id)
            elif isinstance(node, ast.arg):
                defined.add(node.arg)
        clashes = (defined - imported - {"_"}) & reserved
        assert not clashes, (name, clashes)


def _run_full_block(start_marker, end_marker, scope):
    source = _filled("full")
    exec(source[source.index(start_marker):source.index(end_marker)], scope)
    return scope


def test_full_template_exe_and_libc_fallback():
    ELF = lambda path: mock.Mock(path=path, libc="system-libc")
    base = {"ELF": ELF, "context": mock.Mock(), "exe": ELF("./chall"),
            "os": mock.Mock(environ={}), "shutil": mock.Mock(which=lambda name: None)}
    scope = _run_full_block("# EXE=", "_, host", dict(base, args=mock.Mock(EXE="")))
    assert scope["exe"].path == "./chall" and scope["libc"] == "system-libc"

    scope = _run_full_block("# EXE=", "_, host",
                            dict(base, args=mock.Mock(EXE="./other"), libc="challenge-libc"))
    assert scope["exe"].path == "./other"
    assert scope["libc"] == "challenge-libc"  # a provided libc wins


def test_full_template_shorthands_follow_reconnect():
    scope = _run_full_block("# shorthands", "\np = start()\n", {})
    first, second = mock.Mock(), mock.Mock()
    scope["p"] = first
    scope["sla"](b">", b"1")
    scope["p"] = second  # what `p = start()` does
    scope["sl"](b"x")
    scope["ru"](b"$")
    first.sendlineafter.assert_called_once_with(b">", b"1")
    second.sendline.assert_called_once_with(b"x")
    second.recvuntil.assert_called_once_with(b"$")
    assert not first.sendline.called


def test_check_variable_name():
    assert core.check_variable_name("exe") is None
    assert core.check_variable_name("libc") is None
    assert "builtin" in core.check_variable_name("input")
    assert "valid" in core.check_variable_name("class")
    assert "valid" in core.check_variable_name("my-bin")
    assert "module" in core.check_variable_name("io")


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            print(name)
            fn()
    print("\nok")
