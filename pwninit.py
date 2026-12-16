#!/usr/bin/python3
"""Automates the initialization of a pwn challenge.

Implements what io12/pwninit v3.3.3 does, in Python.
"""
import os

from src import config
from src import core
from src import deb
from src import docker
from src import log
from src import templates
from src import utils


def print_found(binary, libraries):
    if binary is not None:
        log.info(f"bin: {log.blue(binary)}")
    if libraries.get("libc", None):
        log.info(f"libc: {log.orange(libraries['libc'])}")
    if libraries.get("ld", None):
        log.info(f"ld: {log.green(libraries['ld'])}")


def visit_libc(libc, libraries, do_unstrip=True):
    """Everything that depends on knowing the libc version.

    1. download the linker, if one wasn't found
    2. unstrip the libc, if it has no debug symbols
    """
    libc_version = core.get_libc_version(libc)
    if libc_version is None:
        return

    if libraries.get("ld", None) is None:
        try:
            core.fetch_ld(libc_version)
        except Exception as exception:
            log.warn("failed fetching ld", exception)

    if do_unstrip:
        try:
            core.unstrip_libc(libc, libc_version)
        except Exception as exception:
            log.warn("failed unstripping libc", exception)


def run(args):
    if args.cache:
        deb.CACHE_DIR = deb.default_cache_dir()
    deb.VERIFY = args.verify

    if args.docker:
        # extracted into the current folder, where detection below finds them
        docker.fetch_libraries(args.docker, root=args.docker_root)
        print()

    binary, libraries = core.find_binaries(
        binary=args.binary, libc=args.libc, ld=args.ld)
    print_found(binary, libraries)
    print()

    if binary is None:
        log.warn("failed setting binary to be executable", "binary not found")
    elif not utils.is_executable(binary):
        log.info(f"Setting {binary!r} executable")
        utils.chmod_x(binary)

    if libraries.get("libc", None):
        visit_libc(libraries["libc"], libraries, do_unstrip=not args.no_unstrip)

    # Redo detection in case the ld was downloaded
    binary, libraries = core.find_binaries(
        binary=binary, libc=args.libc, ld=args.ld, libraries=libraries)

    ld = libraries.get("ld", None)
    if ld and not utils.is_executable(ld):
        log.info(f"Setting {ld!r} executable")
        utils.chmod_x(ld)

    patched = binary
    if binary is not None and not args.no_patch_bin:
        print()
        if args.use_patchelf and not args.manual_patch:
            log.info("Patching binary using patchelf")
            patched = core.patch_binary_patchelf(binary, libraries, output=args.output)
        else:
            log.info("Patching binary manually")
            patched = core.patch_binary(binary, libraries, output=args.output)
        utils.chmod_x(patched)

    if not args.no_template:
        print()
        if os.path.exists("solve.py"):
            log.warning("solve.py already exists")
        else:
            core.write_solvepy(
                patched, libraries,
                template=args.template,
                template_path=args.template_path,
                names={"bin": args.template_bin_name,
                       "libc": args.template_libc_name,
                       "ld": args.template_ld_name},
            )


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        formatter_class=argparse.RawTextHelpFormatter,
        description=("Automates the initialization of a pwn challenge.\n"
                     f"The config.py file is located at {config.__file__}"))
    ap.add_argument("-b", "--bin", default=None, dest="binary",
        help="Binary to pwn")
    ap.add_argument("--libc", default=None, dest="libc",
        help="Challenge libc")
    ap.add_argument("--ld", default=None, dest="ld",
        help="A linker to preload the libc")
    ap.add_argument("--template-path", default=None,
        help="Path to custom pwntools solve script template")
    ap.add_argument("--template-bin-name", default=config.TEMPLATE_BINARY_NAME,
        help="Name of binary variable for pwntools solve script")
    ap.add_argument("--template-libc-name", default=config.TEMPLATE_LIBC_NAME,
        help="Name of libc variable for pwntools solve script")
    ap.add_argument("--template-ld-name", default=config.TEMPLATE_LD_NAME,
        help="Name of linker variable for pwntools solve script")
    ap.add_argument("--no-patch-bin", default=False, action="store_true",
        help="Disable patching the binary")
    ap.add_argument("--no-template", default=False, action="store_true",
        help="Disable generating template solve script")
    ap.add_argument("-nu", "--no-unstrip", default=False, action="store_true",
        help="Disable unstripping of the libc")
    ap.add_argument("--use-patchelf", default=config.USE_PATCHELF,
        action="store_true",
        help="Use patchelf for patching the binary (the default)")
    ap.add_argument("--manual-patch", default=False, action="store_true",
        help=("Rewrite PT_INTERP/DT_NEEDED in place instead of running\n"
              "patchelf, so no sections are moved"))
    ap.add_argument("-t", "--template", default=config.DEFAULT_TEMPLATE,
        dest="template", choices=templates.get_available_templates(),
        help=("Template of solve script. "
              f"Templates are stored in {templates.get_templates_folder()}"))
    ap.add_argument("-o", "--output", default=None, dest="output",
        help=("Place patched binary into OUTPUT "
              f"(defaults to BINARY{config.PATCHED_BINARY_SUFFIX})"))
    ap.add_argument("--cache", default=config.CACHE, action="store_true",
        help="Keep downloaded packages in ~/.cache/pwninit and reuse them")
    ap.add_argument("--verify", default=config.VERIFY, action="store_true",
        help=("Check packages against the distro's published checksum,\n"
              "and refuse them if it can't be found or doesn't match"))
    ap.add_argument("--docker", nargs="?", const="Dockerfile", default=None,
        metavar="DOCKERFILE",
        help=("Build DOCKERFILE (default ./Dockerfile) and copy its libc and\n"
              "linker here first. Runs the Dockerfile's RUN steps!"))
    ap.add_argument("--docker-root", default="/",
        help=("Where the challenge's filesystem sits inside the image\n"
              "(e.g. /srv for pwn.red/jail). Default: /"))

    run(ap.parse_args(argv))


if __name__ == "__main__":
    main()
