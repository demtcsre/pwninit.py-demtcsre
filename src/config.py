# Defaults match io12/pwninit v3.3.3's command-line defaults.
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

# The name pwninit symlinks to the challenge libc so the linker finds it.
LIBC_FILE_NAME = "libc.so.6"

# The linker lost its version-suffixed name in glibc 2.34.
LD_RENAME_VERSION = (2, 34)
