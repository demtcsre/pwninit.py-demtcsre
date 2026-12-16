from elftools.elf.elffile import ELFFile

from . import config
from . import deb
from . import elfutils

# The markers distro glibc builds stamp into libc, e.g.
# "GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3) stable release version 2.35"
# "GNU C Library (Debian GLIBC 2.36-9+deb12u4) stable release version 2.36"
VERSION_CUTS = (
    (b"GNU C Library (Ubuntu GLIBC ", "ubuntu"),
    (b"GNU C Library (Ubuntu EGLIBC ", "ubuntu"),
    (b"GNU C Library (Debian GLIBC ", "debian"),
)

# pwninit only knows how to fetch x86 packages.
SUPPORTED_ARCHES = ("i386", "amd64")


class LibcVersion:
    """A distro glibc version, e.g. string="2.35-0ubuntu3", arch="amd64"."""

    def __init__(self, string, arch=None, distro="ubuntu"):
        self.string = string
        self.string_short = string.split("-")[0]
        self.arch = arch
        self.distro = distro

    def __str__(self):
        # The form Ubuntu package filenames use.
        return f"{self.string}_{self.arch}"

    @property
    def version(self):
        """(2, 35) — for comparisons, so 2.9 sorts before 2.34."""
        try:
            return tuple(int(x) for x in self.string_short.split("."))
        except ValueError:
            return ()

    @property
    def version_string(self):
        """"2.35" — the upstream release, as used in glibc source archives."""
        return self.string_short

    @property
    def is_supported(self):
        return self.arch in SUPPORTED_ARCHES

    def _format_debname(self, name, arch=None):
        if arch is None:
            arch = self.arch
        return f"{name}_{self.string}_{arch}.deb"

    @property
    def libc_debname(self):
        return self._format_debname("libc6")

    @property
    def libc_dbg_debname(self):
        return self._format_debname("libc6-dbg")

    @property
    def libc_src_debname(self):
        return self._format_debname("glibc-source", arch="all")

    @property
    def ld_name(self):
        """Name of the linker inside the libc6 package.

        Up to 2.33 it was versioned (ld-2.31.so); 2.34 dropped the version and
        left only the runtime name.
        """
        if self.version and self.version < config.LD_RENAME_VERSION:
            return f"ld-{self.string_short}.so"
        return "ld-linux.so.2" if self.arch == "i386" else "ld-linux-x86-64.so.2"

    @property
    def ld_out_name(self):
        """What pwninit saves the linker as, regardless of its name in the deb."""
        return f"ld-{self.string_short}.so"

    @property
    def libc_dbg_names(self):
        """Candidate names of the detached symbols inside libc6-dbg."""
        return [f"libc-{self.string_short}.so"]

    def _urls(self, debname):
        """Candidate download urls, tried in order by deb.fetch()."""
        if self.distro == "debian":
            return deb.get_debian_binary_urls(debname)
        return [deb.get_ubuntu_binary_url(debname)]

    def get_libc_pkgurls(self):
        return self._urls(self.libc_debname)

    def get_libc_dbg_pkgurls(self):
        return self._urls(self.libc_dbg_debname)

    def get_libc_src_pkgurls(self):
        return self._urls(self.libc_src_debname)


def find_version(data):
    """(version string, distro) from a libc's bytes, or (None, None)."""
    for cut, distro in VERSION_CUTS:
        start = data.find(cut)
        if start == -1:
            continue
        start += len(cut)
        end = data.find(b")", start)
        if end == -1:
            break
        return data[start:end].decode(), distro
    return None, None


def explain_unknown(data):
    """Why find_version() found nothing, worded for the user."""
    start = data.find(b"GNU C Library (")
    if start != -1:
        banner = data[start:data.find(b")", start) + 1].decode(errors="replace")
        return (f"unsupported glibc build {banner!r}: only Ubuntu and Debian "
                "packages can be fetched")
    if b"musl libc" in data:
        return ("this is musl libc (Alpine?), not glibc: there are no packages "
                "to fetch, use the provided files as they are")
    return "failed finding a glibc version string (is it a libc?)"


def get_libc_version_string(libc):
    """Pull the distro version string out of a libc's bytes."""
    with open(libc, "rb") as f:
        return find_version(f.read())[0]


def detect(libc, require_arch=True):
    """Read a libc's version and architecture. Raises if either is unusable.

    glibc-source is architecture independent, so pwnsrc passes require_arch=False
    and works on libcs pwninit itself can't fetch packages for.
    """
    with open(libc, "rb") as f:
        data = f.read()
        string, distro = find_version(data)
        if string is None:
            raise LookupError(explain_unknown(data))
        f.seek(0)
        arch = elfutils.get_arch(ELFFile(f))
    version = LibcVersion(string, arch=arch, distro=distro)
    if require_arch and not version.is_supported:
        raise ValueError(f"{libc}: architecture is not x86")
    return version
