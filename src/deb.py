import gzip
import io
import lzma
import os
import shutil
import subprocess
import tarfile
import urllib.error
import urllib.request

from . import config

AR_MAGIC = b"!<arch>\n"
AR_HEADER_SIZE = 60


def get_ubuntu_binary_url(debname):
    return f"{config.PKG_URL}/{debname}"


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "pwninit"})
    with urllib.request.urlopen(request) as response:
        return response.read()


def ar_members(data):
    """Yield (name, bytes) for every member of an ar archive.

    A .deb is an ar archive of debian-binary, control.tar.* and data.tar.*.
    Parsing it here avoids depending on binutils.
    """
    if data[:len(AR_MAGIC)] != AR_MAGIC:
        raise ValueError("not an ar archive")
    off = len(AR_MAGIC)
    while off + AR_HEADER_SIZE <= len(data):
        header = data[off:off + AR_HEADER_SIZE]
        name = header[:16].decode("utf-8", "replace").strip().rstrip("/")
        size = int(header[48:58].decode().strip())
        off += AR_HEADER_SIZE
        yield name, data[off:off + size]
        off += size + (size & 1)  # members are padded to 2 bytes


def decompress(name, blob):
    if name.endswith(".gz"):
        return gzip.decompress(blob)
    if name.endswith(".xz"):
        return lzma.decompress(blob)
    if name.endswith(".zst"):
        try:
            import zstandard
        except ImportError:
            # tarfile only learned .zst in python 3.14
            return subprocess.run(["zstd", "-dc"], input=blob,
                                  stdout=subprocess.PIPE, check=True).stdout
        return zstandard.ZstdDecompressor().decompress(blob, max_output_size=1 << 31)
    raise ValueError(f"data.tar has unknown extension: {name}")


def open_data_tar(deb_bytes):
    """Return the tarfile for the data.tar.* member of a .deb."""
    for name, blob in ar_members(deb_bytes):
        if name.startswith("data.tar"):
            return tarfile.open(fileobj=io.BytesIO(decompress(name, blob)))
    raise LookupError("failed to find data.tar in package")


def find_member(tar, names):
    """First tar member whose basename or full path is in names."""
    for member in tar:
        if os.path.basename(member.name) in names or member.name in names:
            return member
    return None


def write_pkg_file(url, names, out_path):
    """Download a .deb, find a file inside it, and extract that file.

    This is the Rust libc_deb::write_ubuntu_pkg_file().
    """
    deb_bytes = download(url)
    with open_data_tar(deb_bytes) as tar:
        member = find_member(tar, names)
        if member is None:
            raise LookupError(f"failed to find {names} in package")
        with tar.extractfile(member) as fsrc, open(out_path, "wb") as fdst:
            shutil.copyfileobj(fsrc, fdst)
        return member.name


class DebPackage:
    """A downloaded .deb, exposing its data.tar. Used by pwnsrc.py."""

    def __init__(self, url):
        self.tar = None
        self.error = None
        if url is None:
            self.error = "no download url"
            return
        try:
            self.tar = open_data_tar(download(url))
        except Exception as exception:
            self.error = str(exception)

    def close(self):
        if self.tar:
            self.tar.close()
            self.tar = None

    def __enter__(self):
        return self

    def __exit__(self, exception_type, exception_value, exception_traceback):
        self.close()
