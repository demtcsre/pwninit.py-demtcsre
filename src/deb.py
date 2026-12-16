import gzip
import hashlib
import io
import json
import lzma
import os
import shutil
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

from . import config
from . import log

AR_MAGIC = b"!<arch>\n"
AR_HEADER_SIZE = 60

# Set from --cache / --verify (or config.py) by the entry points.
CACHE_DIR = None
VERIFY = False


def default_cache_dir():
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return os.path.join(base, "pwninit")


def get_ubuntu_binary_url(debname):
    return f"{config.PKG_URL}/{debname}"


def get_debian_binary_urls(debname):
    return [f"{pool}/{debname}" for pool in config.DEBIAN_POOL_URLS]


def split_debname(debname):
    """"libc6_2.36-9+deb12u4_amd64.deb" -> ("libc6", "2.36-9+deb12u4", "amd64")"""
    return tuple(debname[:-len(".deb")].split("_"))


def snapshot_sha1(debname):
    """sha1 of a Debian package, from snapshot.debian.org's machine API."""
    package, version, _ = split_debname(debname)
    url = (f"{config.DEBIAN_SNAPSHOT_URL}/mr/binary/{urllib.parse.quote(package)}/"
           f"{urllib.parse.quote(version)}/binfiles?fileinfo=1")
    for sha1, files in json.loads(download(url))["fileinfo"].items():
        if any(info["name"] == debname for info in files):
            return sha1
    raise RuntimeError(f"snapshot.debian.org has no {debname}")


def launchpad_sha256(debname):
    """sha256 of an Ubuntu package, as published by the Launchpad API."""
    package, version, arch = split_debname(debname)
    query = urllib.parse.urlencode({"ws.op": "getPublishedBinaries",
                                    "binary_name": package, "version": version,
                                    "exact_match": "true"})
    entries = json.loads(download(f"{config.LAUNCHPAD_API_URL}?{query}"))["entries"]
    for entry in entries:
        # arch "all" packages are published under every architecture
        if arch != "all" and not entry["distro_arch_series_link"].endswith("/" + arch):
            continue
        files = json.loads(download(
            entry["self_link"] + "?ws.op=binaryFileUrls&include_meta=true"))
        for info in files:
            if os.path.basename(info["url"]) == debname:
                return info["sha256"]
    raise RuntimeError(f"Launchpad publishes no checksum for {debname}")


def expected_hash(debname, url):
    """(algorithm, hex digest) the distro publishes for debname."""
    try:
        if "debian.org" in url:
            return "sha1", snapshot_sha1(debname)
        return "sha256", launchpad_sha256(debname)
    except (RuntimeError, ValueError, KeyError) as exception:
        raise RuntimeError(f"--verify: no published checksum for {debname}: "
                           f"{exception}") from None


def check_hash(data, algorithm, expected, name):
    actual = hashlib.new(algorithm, data).hexdigest()
    if actual != expected.lower():
        raise RuntimeError(f"{algorithm} mismatch for {name}: expected {expected}, "
                           f"got {actual}. Refusing to use it.")


def fetch(urls):
    """A .deb's bytes: from the cache, or downloaded (and cached), verified
    against the distro's checksum when VERIFY is set."""
    debname = os.path.basename(urls[0])
    expected = expected_hash(debname, urls[0]) if VERIFY else None
    cached = os.path.join(CACHE_DIR, debname) if CACHE_DIR else None

    if cached and os.path.isfile(cached):
        log.info(f"Using cached {cached}")
        with open(cached, "rb") as f:
            data = f.read()
        if expected:
            try:
                check_hash(data, *expected, cached)
            except RuntimeError as exception:
                raise RuntimeError(f"{exception} Delete the cached file.") from None
        return data

    data = download_any(urls)
    if expected:
        check_hash(data, *expected, debname)
        log.success(f"{expected[0]} of {debname} matches the published checksum")
    if cached:
        os.makedirs(CACHE_DIR, exist_ok=True)
        # write then rename, so an interrupted run never leaves a partial .deb
        fd, temp = tempfile.mkstemp(dir=CACHE_DIR, suffix=".part")
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(temp, cached)
    return data


def download_any(urls):
    """Download from the first url that works.

    Debian packages that left the pools fall back to snapshot.debian.org, and
    are checked against the sha1 it publishes.
    """
    debname = os.path.basename(urls[0])
    errors = []
    for url in urls:
        log.info(url)
        try:
            return download(url)
        except RuntimeError as exception:
            errors.append(str(exception))
    if "debian.org" in urls[0]:
        try:
            sha1 = snapshot_sha1(debname)
        except (RuntimeError, ValueError, KeyError) as exception:
            errors.append(f"snapshot lookup: {exception}")
        else:
            url = f"{config.DEBIAN_SNAPSHOT_URL}/file/{sha1}"
            log.info(url)
            data = download(url)
            check_hash(data, "sha1", sha1, debname)
            return data
    raise RuntimeError("; ".join(errors))


DOWNLOAD_TIMEOUT = 60


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "pwninit"})
    try:
        with urllib.request.urlopen(request, timeout=DOWNLOAD_TIMEOUT) as response:
            return response.read()
    except urllib.error.HTTPError as exception:
        raise RuntimeError(f"download of {url} failed: HTTP {exception.code} "
                           "(no such package for this libc version?)") from None
    except (urllib.error.URLError, OSError) as exception:
        reason = getattr(exception, "reason", exception)
        raise RuntimeError(f"download of {url} failed: {reason}") from None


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
            from compression import zstd  # stdlib since python 3.14
            return zstd.decompress(blob)
        except ImportError:
            pass
        try:
            import zstandard
        except ImportError:
            try:
                return subprocess.run(["zstd", "-dc"], input=blob,
                                      stdout=subprocess.PIPE, check=True).stdout
            except FileNotFoundError:
                raise RuntimeError("package is zstd-compressed: install the "
                                   "zstandard module or the zstd tool") from None
        return zstandard.ZstdDecompressor().decompress(blob, max_output_size=1 << 31)
    raise ValueError(f"data.tar has unknown extension: {name}")


def open_data_tar(deb_bytes):
    """Return the tarfile for the data.tar.* member of a .deb."""
    for name, blob in ar_members(deb_bytes):
        if name.startswith("data.tar"):
            return tarfile.open(fileobj=io.BytesIO(decompress(name, blob)))
    raise LookupError("failed to find data.tar in package")


def find_member(tar, names):
    """First regular-file member whose basename or full path is in names.

    Symlinks are skipped: absolute ones (/lib64/ld-linux-x86-64.so.2) can't be
    resolved inside the archive, and the real file has the same basename.
    """
    for member in tar:
        if not member.isfile():
            continue
        if os.path.basename(member.name) in names or member.name in names:
            return member
    return None


def write_pkg_file(urls, names, out_path):
    """Download a .deb, find a file inside it, and extract that file.

    This is the Rust libc_deb::write_ubuntu_pkg_file().
    """
    deb_bytes = fetch(urls)
    with open_data_tar(deb_bytes) as tar:
        member = find_member(tar, names)
        if member is None:
            raise LookupError(f"failed to find {names} in package")
        with tar.extractfile(member) as fsrc, open(out_path, "wb") as fdst:
            shutil.copyfileobj(fsrc, fdst)
        return member.name


class DebPackage:
    """A downloaded .deb, exposing its data.tar. Used by pwnsrc.py."""

    def __init__(self, urls):
        self.tar = None
        self.error = None
        if not urls:
            self.error = "no download url"
            return
        try:
            self.tar = open_data_tar(fetch(urls))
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
