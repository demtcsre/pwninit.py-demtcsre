#!/usr/bin/env python3

import os
import shlex
import shutil

from pwn import *

{bindings}

context.binary = {bin_name}
# pwntools handles DEBUG/SILENT/LOG_LEVEL= itself, before this file runs;
# assigning log_level here would overwrite what it already chose

# where gdb opens: $PWNINIT_TERMINAL wins, then tmux, then Windows Terminal on
# this WSL distro; otherwise pwntools picks
if os.environ.get("PWNINIT_TERMINAL"):
    context.terminal = shlex.split(os.environ["PWNINIT_TERMINAL"])
elif os.environ.get("TMUX"):
    context.terminal = ["tmux", "splitw", "-h"]
elif os.environ.get("WSL_DISTRO_NAME"):
    context.terminal = ["wt.exe", "wsl", "-d", os.environ["WSL_DISTRO_NAME"]]
if shutil.which("pwndbg") and hasattr(context, "gdb_binary"):
    context.gdb_binary = "pwndbg"

libc = globals().get("{libc_name}")
ld = globals().get("{ld_name}")

_, host, port = "nc host 1337".split()

gdbscript = """
b main
continue
"""


def start(argv=[], *a, **kw):
    """Local process with args.LOCAL, otherwise the remote host."""
    if not args.LOCAL:
        io = connect(host, int(port))
        if args.GDB:
            gdb.attach(io, gdbscript=gdbscript)
        return io
    kw.setdefault("env", {"SHELL": "/bin/sh"})
    if args.GDB:
        return gdb.debug({proc_args} + argv, gdbscript=gdbscript, *a, **kw)
    return process({proc_args} + argv, *a, **kw)


def logx(**kwargs):
    """logx(libc=libc.address, heap=heap) -> hex, and flags a bad base.

    A libc or heap base that isn't page-aligned means the offset is wrong,
    which is the mistake worth catching early.
    """
    for name, value in kwargs.items():
        if hasattr(value, "address"):
            value = value.address
        info(f"{name} = {value:#x}")
        if value & 0xFFF:
            warn(f"{name} is not page-aligned, is the offset right?")


def ua(x):
    """Unpack a leak of any length, little endian, padding as needed."""
    return int.from_bytes(x.ljust(8, b"\x00")[:8], "little")


def se(x):
    """str/int -> bytes."""
    return str(x).encode()


def cyc(n):
    return cyclic(n, n=context.bytes)


def cyc_find(x):
    """Offset of a value recovered from a crash: cyc_find(0x6161616c)."""
    return cyclic_find(x, n=context.bytes)


p = io = start()

# shorthands, bound after the process exists
s, sl, sa, sla = p.send, p.sendline, p.sendafter, p.sendlineafter
r, rl, ru, rn = p.recv, p.recvline, p.recvuntil, p.recvn

# good luck pwning :)

p.interactive()
