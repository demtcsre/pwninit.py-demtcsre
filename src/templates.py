import os
import re

# Only these placeholders are substituted, so a template may contain braces of
# its own (dicts, f-strings, gdbscript blocks) without needing to escape them.
FIELDS = ("bindings", "proc_args", "bin_name", "libc_name", "ld_name")
FIELD_RE = re.compile(r"\{(" + "|".join(FIELDS) + r")\}")


def get_templates_folder():
    return os.path.join(os.path.dirname(__file__), "../templates/")


def get_available_templates():
    templates = []
    for file in os.listdir(get_templates_folder()):
        if not file.endswith(".py"):
            continue
        templates.append(file.rsplit(".py", 1)[0])
    return sorted(templates)


def get_template(name):
    path = os.path.join(get_templates_folder(), f"{name}.py")
    try:
        f = open(path, "r")
    except OSError:
        return None

    with f:
        return f.read()


def read_template_path(path):
    """Load a template from an arbitrary file (--template-path)."""
    try:
        with open(path, "r") as f:
            return f.read()
    except OSError:
        return None


def fill(template, fields):
    return FIELD_RE.sub(lambda m: fields[m.group(1)], template)
