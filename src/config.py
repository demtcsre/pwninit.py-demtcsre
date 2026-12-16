# Defaults match io12/pwninit v3.3.3's command-line defaults, except
# DEFAULT_TEMPLATE: "full" here, "default" for io12's exact solve.py.
TEMPLATE_BINARY_NAME = "exe"
TEMPLATE_LIBC_NAME = "libc"
TEMPLATE_LD_NAME = "ld"
DEFAULT_TEMPLATE = "full"
PATCHED_BINARY_SUFFIX = "_patched"
GLIBC_SOURCE_FORMAT = "glibc-source-{version}{ext}"

# io12/pwninit patches with patchelf. Set False (or pass --manual-patch) to
# rewrite PT_INTERP/DT_NEEDED in place instead, which moves no sections.
USE_PATCHELF = True

# Where Ubuntu publishes every historical glibc package.
PKG_URL = "https://launchpad.net/ubuntu/+archive/primary/+files"

# Debian keeps only current versions in its pools; older ones are fetched from
# snapshot.debian.org, whose API also gives the file's sha1.
DEBIAN_POOL_URLS = (
    "https://deb.debian.org/debian/pool/main/g/glibc",
    "https://deb.debian.org/debian-security/pool/updates/main/g/glibc",
)
DEBIAN_SNAPSHOT_URL = "https://snapshot.debian.org"
LAUNCHPAD_API_URL = "https://api.launchpad.net/devel/ubuntu/+archive/primary"

# Opt-in extras, also available as --cache / --verify.
# CACHE keeps downloaded .debs in $XDG_CACHE_HOME/pwninit (~/.cache/pwninit).
# VERIFY checks each .deb against the checksum its distro publishes (sha256
# from Launchpad, sha1 from snapshot.debian.org) and refuses on mismatch or
# when no checksum can be found.
CACHE = False
VERIFY = False

# The name pwninit symlinks to the challenge libc so the linker finds it.
LIBC_FILE_NAME = "libc.so.6"

# The linker lost its version-suffixed name in glibc 2.34.
LD_RENAME_VERSION = (2, 34)
