#!/usr/bin/python3
"""Fetches the glibc source matching a libc, for stepping through it in gdb."""
import os
import shutil
import sys
import tarfile

from src import config
from src import core
from src import deb
from src import log


def fetch_source(libc, source_format=config.GLIBC_SOURCE_FORMAT):
    """Download the glibc source archive matching libc. Returns its path."""
    log.info(f"libc: {libc}")
    # arch isn't necessary to fetch glibc-source, so this works on any arch
    libc_version = core.get_libc_version(libc, require_arch=False)
    if libc_version is None:
        log.fatal("Failed to find libc version")

    full_ext = ".tar.xz"  # seems to be the only one used
    source = source_format.format(version=libc_version.version_string, ext=full_ext)
    if os.path.exists(source):
        return source, False

    log.info("Fetching glibc source")
    with deb.DebPackage(libc_version.get_libc_src_pkgurls()) as pkg:
        if pkg.tar is None:
            log.fatal(f"Failed to fetch files: {pkg.error!r}")
        src = f"./usr/src/glibc/glibc-{libc_version.version_string}{full_ext}"
        try:
            fsrc = pkg.tar.extractfile(src)
        except KeyError:
            log.fatal(f"Failed to find {src!r}")
        with open(source, "wb+") as fdst, fsrc:
            shutil.copyfileobj(fsrc, fdst)
    log.success(f"Successfully written glibc-source to {source!r}")
    return source, True


def extract_files(source, files):
    """Pull named source files out of the archive into the current folder."""
    filenames = [os.path.basename(file) for file in files]
    for filename in filenames:
        if filenames.count(filename) > 1:
            log.fatal(f"Duplicate {filename!r} files provided!")

    log.info("Finding source code files")
    file_to_members = {}
    with tarfile.open(source, "r") as tar:
        for member in tar.getmembers():
            basename = os.path.basename(member.name)
            for file, filename in zip(files, filenames):
                if filename != basename:
                    continue
                if filename != file:
                    # file includes a folder, so the folders must match too
                    # commonpath() is used to allow for "./"
                    if os.path.commonpath([file, member.name]) != member.name:
                        continue
                members = file_to_members.setdefault(file, [])
                # tar files can contain duplicates
                if not any(member.name == other.name for other in members):
                    members.append(member)

        for file, filename in zip(files, filenames):
            members = file_to_members.get(file, None)
            if members is None:
                log.error(f"{file!r} wasn't found")
                continue
            if len(members) > 1:
                locations = "\n".join(member.name for member in members)
                log.error(f"{file!r} has multiple locations\n{locations}")
                continue
            if os.path.exists(filename):
                log.error(f"{filename!r} already exists")
                continue
            with tar.extractfile(members[0]) as fsrc, open(filename, "wb+") as fdst:
                shutil.copyfileobj(fsrc, fdst)
            log.success(f"Successfully extracted {file!r}")


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        formatter_class=argparse.RawTextHelpFormatter,
        description=("Fetches an archive containing glibc source code using libc, "
                     "and can extract the specified source code files.\n"
                     f"The config.py file is located at {config.__file__}"))
    ap.add_argument("--libc", default=None,
        help="Path of libc")
    ap.add_argument("-s", "--source", default=None,
        help="Path of glibc source archive")
    ap.add_argument("-f", "--files", default=None, nargs="+",
        help="Names/full paths of source code files to fetch")
    ap.add_argument("--cache", default=config.CACHE, action="store_true",
        help="Keep downloaded packages in ~/.cache/pwninit and reuse them")
    ap.add_argument("--verify", default=config.VERIFY, action="store_true",
        help="Check packages against the distro's published checksum")

    args = ap.parse_args(argv)
    if args.cache:
        deb.CACHE_DIR = deb.default_cache_dir()
    deb.VERIFY = args.verify
    source = args.source
    fetched_source = False

    if source is None:
        libc = args.libc
        if libc is None:
            _, libraries = core.find_binaries(binary="", ld="")
            libc = libraries.get("libc", None)
        if libc is None:
            log.fatal("No libc was supplied or found!")
        source, fetched_source = fetch_source(libc)
    else:
        try:
            open(source, "rb").close()
        except OSError as exception:
            log.fatal(f"Can't open glibc-source file: {exception!r}")

    if not args.files:
        if not fetched_source:
            print()
            log.warning("No source code files provided to extract")
        sys.exit(0)

    if args.source is None:
        # separate the following logging from previous logging
        print()
    log.info(f"glibc source: {source}")
    extract_files(source, args.files)


if __name__ == "__main__":
    main()
