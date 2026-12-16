import os
import subprocess

EXEC_BITS = 0o111


def run_command(cmd, args, cwd=None):
    args = [cmd] + args
    try:
        proc = subprocess.run(args, capture_output=True, text=True, cwd=cwd)
    except Exception as exception:
        return "", str(exception)
    if proc.returncode == 0:
        # success; stderr may still carry harmless warnings (patchelf does this)
        return proc.stdout, ""
    return proc.stdout, proc.stderr or f"exited with status {proc.returncode}"


def run_patchelf(path, args):
    return run_command("patchelf", [path] + args)


def run_eu_unstrip(stripped, debug, output=None):
    args = [stripped, debug]
    if output:
        args += ["-o", output]
    return run_command("eu-unstrip", args)


def chmod_x(path):
    """chmod +x, in-process. Matches the Rust set_exec(), which ors in 0o111."""
    os.chmod(path, os.stat(path).st_mode | EXEC_BITS)


def is_executable(path):
    return os.access(path, os.X_OK)


def is_basename(path):
    return os.path.basename(path) == path


def basename_to_relpath(name):
    if is_basename(name):
        return os.path.join(".", name)
    return name
