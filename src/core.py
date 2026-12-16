import os
import re
import shutil
import tempfile

from elftools.elf.elffile import ELFFile

from . import config
from . import deb
from . import elfutils
from . import log
from . import templates
from . import utils
from . import version


# takes the form: libname.so.XXX, libname.so, libname-2.27.so, libname_2.27.so
# also accepts: libcXXX, ld-XXX, ld
def get_lib_name(lib, strict=False):
    basename = os.path.basename(lib)
    # ld names are more complex than other libraries
    if basename.startswith("ld-") or basename == "ld":
        return "ld"
    if basename.startswith("libc") and not basename[4:5].isalpha():
        return "libc"
    match = re.match(r"(.+?)(?:[-_]\d+\.\d+)?\.so", basename)
    if not match:
        if strict:
            return None
        return basename
    return match.group(1)


def is_libc(path):
    """pwninit's rule: an ELF whose filename contains "libc"."""
    return elfutils.is_elf(path) and "libc" in os.path.basename(path)


def is_ld(path):
    """pwninit's rule: an ELF whose filename contains "ld-"."""
    return elfutils.is_elf(path) and "ld-" in os.path.basename(path)


def is_bin(path):
    # "ld" is the symlink --manual-patch leaves behind, never the challenge
    return (elfutils.is_elf(path) and not is_libc(path) and not is_ld(path)
            and os.path.basename(path) != "ld")


def find_binaries(binary=None, libc=None, ld=None, folder=".", libraries=None):
    """Guess whichever of the binary, libc and linker weren't given.

    Entries are walked in sorted order so a re-run picks "chall" over
    "chall_patched"; the Rust version takes whatever readdir returns first.
    """
    if libraries is None:
        libraries = {}
    if ld:
        libraries["ld"] = ld
    if libc:
        libraries["libc"] = libc

    for filename in sorted(os.listdir(folder)):
        path = os.path.join(folder, filename)
        if not elfutils.is_elf(path):
            continue
        if libc is None and "libc" not in libraries and is_libc(path):
            libraries["libc"] = path
        elif ld is None and "ld" not in libraries and is_ld(path):
            libraries["ld"] = path
        elif binary is None and is_bin(path):
            binary = path
    return binary, libraries


def get_libc_version(libc, require_arch=True):
    try:
        libc_version = version.detect(libc, require_arch=require_arch)
    except Exception as exception:
        log.warn("failed detecting libc version", exception)
        return None
    log.info(f"libc version: {libc_version.string} ({libc_version.distro})")
    return libc_version


def fetch_ld(libc_version, folder="."):
    """Download the linker matching the libc and save it as ld-<version>.so."""
    log.info("fetching linker")
    out_path = os.path.join(folder, libc_version.ld_out_name)
    urls = libc_version.get_libc_pkgurls()
    found = deb.write_pkg_file(urls, [libc_version.ld_name], out_path)
    log.success(f"Found matching file: {found}")
    utils.chmod_x(out_path)
    return out_path


def unstrip_libc(libc, libc_version):
    """Download detached debug symbols and merge them into the libc."""
    with open(libc, "rb") as f:
        elf = ELFFile(f)
        if elfutils.has_debug_info(elf):
            return False
        build_id = elfutils.get_build_id(elf)

    log.info("unstripping libc")
    names = list(libc_version.libc_dbg_names)
    if build_id:
        # debug files live at .build-id/<first 2 chars>/<rest>.debug
        names.append(build_id[2:] + ".debug")

    with tempfile.TemporaryDirectory() as tempdir:
        sym_path = os.path.join(tempdir, "libc-syms")
        urls = libc_version.get_libc_dbg_pkgurls()
        found = deb.write_pkg_file(urls, names, sym_path)
        log.success(f"Found matching file: {found}")

        # eu-unstrip merges into its second argument unless given -o
        _, stderr = utils.run_eu_unstrip(libc, sym_path)
        if stderr:
            raise RuntimeError(f"eu-unstrip failed: {stderr.strip()}")
        shutil.copyfile(sym_path, libc)

    log.success(f"Successfully unstripped {libc!r}")
    return True


def symlink_libc(libc):
    """Give the libc the name the linker looks for, if it doesn't have it."""
    if os.path.basename(libc) == config.LIBC_FILE_NAME:
        return
    link = os.path.join(os.path.dirname(libc), config.LIBC_FILE_NAME)
    target = os.path.basename(libc)
    log.info(f"Symlinking {link!r} -> {target!r}")
    try:
        os.symlink(target, link)
    except FileExistsError:
        log.warning(f"{link!r} already exists, skipping")
    except OSError as exception:
        log.error(f"Failed to make symlink: {exception!r}")


def backup_if_same(path, output):
    """-o pointing at the input would destroy the original: keep a copy."""
    if os.path.exists(output) and os.path.samefile(path, output):
        backup = path + ".orig"
        if not os.path.exists(backup):
            shutil.copy2(path, backup)
        log.warning(f"Patching {path!r} in place, original kept as {backup!r}")


def verify_manual_patch(output, expected):
    """Re-read the patched binary: every rewritten string must parse back."""
    try:
        with open(output, "rb") as f:
            elf = ELFFile(f)
            found = [elfutils.get_interp(elf)] + elfutils.get_needed(elf)
    except Exception as exception:
        log.error(f"Patched binary {output!r} no longer parses: {exception!r}")
        return False
    missing = [name for name in expected if name not in found]
    if missing:
        log.error(f"Verification failed: {missing} not found in {output!r}")
        return False
    return True


def patch_binary_patchelf(path, libraries, output=None):
    """Set the copy's RPATH to the libc's folder and its interpreter to the ld.

    This is what pwninit does by default.
    """
    if output is None:
        output = path + config.PATCHED_BINARY_SUFFIX
    libc = libraries.get("libc", None)
    ld = libraries.get("ld", None)

    # One patchelf invocation per option, otherwise offsets and symbols break
    # (io12/pwninit#297).
    patches = []
    if libc:
        lib_dir = os.path.dirname(os.path.join(".", libc)) or "."
        patches.append(("--set-rpath", lib_dir))
    if ld:
        patches.append(("--set-interpreter", utils.basename_to_relpath(ld)))

    # Work out what to patch before copying, so a binary with no libraries
    # doesn't leave an identical _patched copy behind.
    if not patches:
        log.warning(f"No libraries to patch, using original binary {path!r}")
        return path

    if libc:
        symlink_libc(libc)

    backup_if_same(path, output)
    log.info(f"Copying {path!r} to {output!r}")
    if not os.path.exists(output) or not os.path.samefile(path, output):
        shutil.copy(path, output)

    log.info(f"Running patchelf on {output!r}")
    failed = 0
    for option, argument in patches:
        _, stderr = utils.run_patchelf(output, [option, argument])
        if stderr:
            log.error(f"Failed to run patchelf {option} {argument}: {stderr.strip()!r}")
            failed += 1

    if failed:
        log.warning(f"Wrote patched binary to {output!r}, with {failed} missing patch(es)")
    else:
        log.success(f"Successfully wrote patched binary to {output!r}")
    return output


def patch_binary(path, libraries, output=None):
    """Overwrite PT_INTERP and DT_NEEDED in place, then symlink the targets.

    patchelf rewrites program headers and shifts sections, changing the layout
    you're exploiting. Overwriting the existing strings with shorter ones
    ("./libc") leaves every offset untouched.
    """
    patches = []
    with open(path, "rb") as f:
        elf = ELFFile(f)
        interp_patch = elfutils.get_interp_patch(elf)
        if interp_patch is not None:
            patches.append(interp_patch)
        patches += elfutils.get_needed_patches(elf)

    with open(path, "rb") as f:
        contents = bytearray(f.read())

    applied = []
    for needed, offset in patches:
        lib_name = get_lib_name(needed)
        target = libraries.get(lib_name, None)
        if target is None:
            log.error(f"Couldn't find library for {needed!r}, skipping")
            continue
        symlink = "./" + lib_name
        if len(symlink) > len(needed):
            log.error(f"Patch {symlink!r} is longer than {needed!r}, skipping")
            continue
        contents[offset:offset + len(symlink) + 1] = symlink.encode() + b"\x00"
        if os.path.abspath(symlink) != os.path.abspath(target):
            log.info(f"Symlinking {symlink!r} -> {target!r}")
            try:
                os.symlink(target, symlink)
            except FileExistsError:
                log.warning(f"{symlink!r} already exists, skipping")
            except OSError as exception:
                log.error(f"Failed to make symlink: {exception!r}")
        applied.append(symlink)

    if not applied:
        log.warning(f"No patches were made, using original binary {path!r}")
        return path

    if output is None:
        output = path + config.PATCHED_BINARY_SUFFIX
    backup_if_same(path, output)
    with open(output, "wb") as f:
        f.write(bytes(contents))
    shutil.copymode(path, output)
    verify_manual_patch(output, applied)

    missing = len(patches) - len(applied)
    if missing:
        log.warning(f"Wrote patched binary to {output!r}, with {missing} missing patch(es)")
    else:
        log.success(f"Successfully wrote patched binary to {output!r}")
    return output


def make_bindings(binary, libraries, names):
    """The ELF() lines pwninit puts at the top of solve.py."""
    bindings = []
    for key, path in (("bin", binary), ("libc", libraries.get("libc", None)),
                      ("ld", libraries.get("ld", None))):
        if path is not None:
            bindings.append(f'{names[key]} = ELF("{path}")')
    return "\n".join(bindings)


def check_variable_name(name):
    """Why name is a bad solve.py variable, or None if it's fine."""
    import builtins
    import keyword
    if not name.isidentifier() or keyword.iskeyword(name):
        return "is not a valid python variable name"
    if name in dir(builtins):
        return "shadows a python builtin"
    # pwntools re-exports these modules through `from pwn import *`
    if name in ("os", "sys", "re", "time", "io", "string", "random", "struct"):
        return "shadows a module solve.py imports"
    return None


def write_solvepy(binary, libraries, template=None, template_path=None, names=None):
    if names is None:
        names = {"bin": config.TEMPLATE_BINARY_NAME,
                 "libc": config.TEMPLATE_LIBC_NAME,
                 "ld": config.TEMPLATE_LD_NAME}
    for name in names.values():
        problem = check_variable_name(name)
        if problem:
            log.warning(f"Template variable name {name!r} {problem}")

    if template_path:
        script = templates.read_template_path(template_path)
        if script is None:
            log.error(f"Failed to read template {template_path!r}")
            return False
    else:
        script = templates.get_template(template or config.DEFAULT_TEMPLATE)
        if script is None:
            log.error("Failed to get template")
            return False

    script = templates.fill(script, {
        "bindings": make_bindings(binary, libraries, names),
        "proc_args": f"[{names['bin']}.path]",
        "bin_name": names["bin"],
        "libc_name": names["libc"],
        "ld_name": names["ld"],
    })

    with open("solve.py", "w") as f:
        f.write(script)
    utils.chmod_x("solve.py")
    log.success("Successfully written solve.py")
    return True
