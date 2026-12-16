#!/usr/bin/env python3

import os
import shlex
import shutil

from pwn import *

{bindings}

# EXE=./other overrides the binary at run time
if args.EXE:
    {bin_name} = ELF(args.EXE)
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

# no challenge libc: fall back to the one the binary loads on this system
libc = globals().get("{libc_name}") or {bin_name}.libc
ld = globals().get("{ld_name}")

_, host, port = "nc host 1337".split()

gdbscript = """
b main
continue
"""


def start(argv=(), *a, **kw):
    """Local process with args.LOCAL, otherwise the remote host."""
    if not args.LOCAL:
        target = connect(host, int(port))
        if args.GDB:
            gdb.attach(target, gdbscript=gdbscript)
        return target
    kw.setdefault("env", {"SHELL": "/bin/sh"})
    if args.GDB:
        return gdb.debug({proc_args} + list(argv), gdbscript=gdbscript, *a, **kw)
    return process({proc_args} + list(argv), *a, **kw)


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


# shorthands look p up on every call, so they follow a reconnect (p = start())
def s(*a, **kw):
    return p.send(*a, **kw)


def sl(*a, **kw):
    return p.sendline(*a, **kw)


def sa(*a, **kw):
    return p.sendafter(*a, **kw)


def sla(*a, **kw):
    return p.sendlineafter(*a, **kw)


def r(*a, **kw):
    return p.recv(*a, **kw)


def rl(*a, **kw):
    return p.recvline(*a, **kw)


def ru(*a, **kw):
    return p.recvuntil(*a, **kw)


def rn(*a, **kw):
    return p.recvn(*a, **kw)


p = start()

# good luck pwning :)

p.interactive()
