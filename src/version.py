from elftools.elf.elffile import ELFFile

from . import config
from . import deb
from . import elfutils

# The markers Ubuntu's glibc build stamps into libc, e.g.
# "GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3) stable release version 2.35"
VERSION_CUTS = (
    b"GNU C Library (Ubuntu GLIBC ",
    b"GNU C Library (Ubuntu EGLIBC ",
)

# pwninit only knows how to fetch x86 packages.
SUPPORTED_ARCHES = ("i386", "amd64")


class LibcVersion:
    """An Ubuntu glibc version, e.g. string="2.35-0ubuntu3", arch="amd64"."""

    def __init__(self, string, arch=None):
        self.string = string
        self.string_short = string.split("-")[0]
        self.arch = arch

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

    def get_libc_pkgurl(self):
        return deb.get_ubuntu_binary_url(self.libc_debname)

    def get_libc_dbg_pkgurl(self):
        return deb.get_ubuntu_binary_url(self.libc_dbg_debname)

    def get_libc_src_pkgurl(self):
        return deb.get_ubuntu_binary_url(self.libc_src_debname)


def get_libc_version_string(libc):
    """Pull the Ubuntu version string out of a libc's bytes."""
    with open(libc, "rb") as f:
        data = f.read()
    for cut in VERSION_CUTS:
        start = data.find(cut)
        if start == -1:
            continue
        start += len(cut)
        end = data.find(b")", start)
        if end == -1:
            break
        return data[start:end].decode()
    return None


def detect(libc, require_arch=True):
    """Read a libc's version and architecture. Raises if either is unusable.

    glibc-source is architecture independent, so pwnsrc passes require_arch=False
    and works on libcs pwninit itself can't fetch packages for.
    """
    string = get_libc_version_string(libc)
    if string is None:
        raise LookupError("failed finding version string")
    with open(libc, "rb") as f:
        arch = elfutils.get_arch(ELFFile(f))
    version = LibcVersion(string, arch=arch)
    if require_arch and not version.is_supported:
        raise ValueError(f"{libc}: architecture is not x86")
    return version
