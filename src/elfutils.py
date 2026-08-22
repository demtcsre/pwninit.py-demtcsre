import os


def is_elf(path):
    if not os.path.isfile(path):
        return False
    with open(path, "rb") as f:
        return f.read(4) == b"\x7fELF"


def vaddr_to_offset(elf, vaddr):
    for segment in elf.iter_segments():
        offset = vaddr - segment.header["p_vaddr"]
        if 0 <= offset < segment.header["p_memsz"]:
            return segment.header["p_offset"] + offset
    return None


def get_segments(elf, p_type):
    return [seg for seg in elf.iter_segments() if seg.header["p_type"] == p_type]


def get_segment(elf, p_type):
    segments = get_segments(elf, p_type)
    if segments:
        return segments[0]
    return None


def get_interp_patch(elf):
    """(interpreter path, its file offset), so the string can be overwritten."""
    interp = get_segment(elf, "PT_INTERP")
    if interp:
        return interp.get_interp_name(), interp.header["p_offset"]
    return None


def get_interp(elf):
    interp = get_interp_patch(elf)
    if interp is None:
        return None
    return interp[0]


def get_dynamic(elf):
    return get_segment(elf, "PT_DYNAMIC")


def get_needed_patches(elf):
    """[(needed library, its file offset in .dynstr)] for every DT_NEEDED."""
    dynamic = get_dynamic(elf)
    if dynamic is None:
        return []
    needed = []
    strtab = None
    for tag in dynamic.iter_tags():
        tag_type = tag.entry["d_tag"]
        if tag_type == "DT_NEEDED":
            needed.append((tag.needed, tag.entry["d_val"]))
        elif tag_type == "DT_STRTAB":
            strtab = vaddr_to_offset(elf, tag.entry["d_ptr"])
    if strtab is None:
        return []
    return [(name, strtab + off) for name, off in needed]


def get_needed_from_dynamic(dynamic):
    return [tag.needed for tag in dynamic.iter_tags()
            if tag.entry["d_tag"] == "DT_NEEDED"]


def get_needed(elf):
    dynamic = get_dynamic(elf)
    if dynamic is None:
        return []
    return get_needed_from_dynamic(dynamic)


def get_runpath_from_dynamic(dynamic):
    runpath = []
    rpath = []
    for tag in dynamic.iter_tags():
        tag_type = tag.entry["d_tag"]
        if tag_type == "DT_RUNPATH":
            runpath = tag.runpath.split(":")
        elif tag_type == "DT_RPATH":
            rpath = tag.rpath.split(":")
    return runpath or rpath


def get_runpath(elf):
    dynamic = get_dynamic(elf)
    if dynamic is None:
        return []
    return get_runpath_from_dynamic(dynamic)


def has_debug_info(elf):
    """Has the libc already been unstripped?"""
    return elf.get_section_by_name(".debug_info") is not None


def get_build_id(elf):
    """Hex build id, used to name the file inside libc6-dbg."""
    section = elf.get_section_by_name(".note.gnu.build-id")
    if section is None:
        return None
    for note in section.iter_notes():
        if note["n_type"] == "NT_GNU_BUILD_ID":
            return note["n_desc"]
    return None


def get_arch(elf):
    arch = {
        ('EM_X86_64', 64): 'amd64',
        ('EM_X86_64', 32): 'amd64',  # x32 ABI
        ('EM_386', 32): 'i386',
        ('EM_486', 32): 'i386',
        ('EM_ARM', 32): 'arm',  # armel/armhf
        ('EM_AARCH64', 64): 'arm64',
        ('EM_MIPS', 32): 'mipsel',
        ('EM_MIPS', 64): 'mips64el',
        ('EM_PPC64', 64): 'ppc64el',
        ('EM_RISCV', 64): 'riscv64',
        ('EM_S390', 64): 's390x',
    }.get((elf['e_machine'], elf.elfclass), elf['e_machine'])
    if arch == "arm":
        if elf["e_flags"] & 0x200:
            # soft-float ABI
            return "armel"
        if elf["e_flags"] & 0x400:
            # hard-float ABI
            return "armhf"
    return arch
