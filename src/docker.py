"""--docker: pull the challenge's libc and linker out of its Docker image."""
import os
import posixpath

from . import log
from . import utils
from .core import get_lib_name

# Tried in order when ldd can't run inside the image (distroless, or a jail
# that keeps the real root under --docker-root, e.g. pwn.red/jail's /srv).
FALLBACK_PATHS = {
    "libc": ("lib/x86_64-linux-gnu/libc.so.6", "lib/i386-linux-gnu/libc.so.6",
             "lib/aarch64-linux-gnu/libc.so.6", "lib/arm-linux-gnueabihf/libc.so.6",
             "lib64/libc.so.6", "lib/libc.so.6", "usr/lib/libc.so.6"),
    "ld": ("lib64/ld-linux-x86-64.so.2", "lib/ld-linux.so.2",
           "lib/ld-linux-aarch64.so.1", "lib/ld-linux-armhf.so.3",
           "lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "usr/lib/ld-linux-x86-64.so.2"),
}


def docker(args):
    """Run docker; returns stdout, raises RuntimeError with docker's message."""
    stdout, error = utils.run_command("docker", args)
    if error:
        raise RuntimeError(f"docker {args[0]} failed: {error.strip()}")
    return stdout


def build(dockerfile):
    """Build the Dockerfile with its own folder as context. Returns the image id."""
    context = os.path.dirname(os.path.abspath(dockerfile))
    log.info(f"Building {dockerfile!r} (this runs the Dockerfile's RUN steps)")
    return docker(["build", "-q", "-f", dockerfile, context]).strip().splitlines()[-1]


def parse_ldd(output):
    """{"libc": path, "ld": path} from ldd's output."""
    found = {}
    for line in output.splitlines():
        tokens = line.split()
        if "=>" in tokens:
            index = tokens.index("=>") + 1
            path = tokens[index] if index < len(tokens) else ""
        else:
            path = tokens[0] if tokens else ""
        if not path.startswith("/"):
            continue
        name = get_lib_name(path)
        if name in ("libc", "ld"):
            found.setdefault(name, path)
    return found


def ldd_paths(image):
    try:
        output = docker(["run", "--rm", "--network", "none",
                         "--entrypoint", "ldd", image, "/bin/sh"])
    except RuntimeError as exception:
        log.warn("ldd failed inside the image, trying well-known paths", exception)
        return {}
    return parse_ldd(output)


def extract(image, root="/", folder="."):
    """Copy libc and ld out of image into folder. Returns {"libc": path, ...}.

    Files already in folder are never overwritten.
    """
    paths = ldd_paths(image) if root == "/" else {}
    container = docker(["create", image, "true"]).strip()
    extracted = {}
    try:
        for name, fallbacks in FALLBACK_PATHS.items():
            if name in paths:
                candidates = [paths[name]]
            else:
                candidates = [posixpath.join(root, path) for path in fallbacks]
            for source in candidates:
                dest = os.path.join(folder, posixpath.basename(source))
                if os.path.exists(dest):
                    log.warning(f"{dest!r} already exists, not overwriting it")
                    extracted[name] = dest
                    break
                try:
                    docker(["cp", "-L", f"{container}:{source}", dest])
                except RuntimeError:
                    continue
                log.success(f"Extracted {source!r} from the image to {dest!r}")
                extracted[name] = dest
                break
            else:
                log.warn(f"failed extracting {name} from the image",
                         f"tried {', '.join(candidates)}")
    finally:
        utils.run_command("docker", ["rm", "-f", container])
    return extracted


def fetch_libraries(dockerfile, root="/", folder="."):
    """Build, then extract. Failures are warnings, so the normal flow goes on."""
    try:
        return extract(build(dockerfile), root=root, folder=folder)
    except RuntimeError as exception:
        log.warn("failed getting libraries from Docker", exception)
        return {}
