#!/usr/bin/env python3
"""Checks the app's translations against the text in its code.

Usage: strings.py EXPORTED_DIR

EXPORTED_DIR holds the .stringsdata files the Swift compiler writes with -emit-localized-strings
(mac/build.sh passes it). Every text in the code needs a Russian translation with the same values in
it, every translation needs a text, and a counted text needs all of Russian's plural forms.
Core.strings (the core's messages) is checked against core/src and the app's code instead.
"""
import json
import plistlib
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

MAC = Path(__file__).resolve().parent.parent
RUSSIAN = MAC / "Resources" / "ru.lproj"
# %@, %lld, %1$@, %#@name@: what a text has filled in. "%%" is a plain percent sign.
VALUE = re.compile(r"%(?:(\d+)\$)?(#@\w+@|@|lld|d)")
RUSSIAN_FORMS = {"one", "few", "many", "other"}


def table(path: Path) -> dict:
    """A .strings or .stringsdict file; plutil reads both, and refuses a broken one."""
    done = subprocess.run(["plutil", "-convert", "xml1", "-o", "-", str(path)], capture_output=True)
    if done.returncode:
        raise SystemExit(f"{path}: {done.stdout.decode()}{done.stderr.decode()}")
    return plistlib.loads(done.stdout)


def exported(folder: Path) -> set[str]:
    keys = set()
    for path in folder.rglob("*.stringsdata"):
        # Output of a source file that is gone stays in the build folder.
        data = json.loads(path.read_text())
        source = data.get("source")
        if source and not Path(source).exists():
            continue
        for entries in data.get("tables", {}).values():
            keys.update(entry["key"] for entry in entries)
    return keys


def needs_translation(key: str) -> bool:
    return any(character.isalpha() for character in VALUE.sub("", key))


def values(text: str, variables: dict | None = None) -> Counter:
    """The values a text takes, by position, so a translation may put them in another order."""
    found = Counter()
    for index, (position, kind) in enumerate(VALUE.findall(text.replace("%%", "")), start=1):
        if kind.startswith("#@"):
            kind = (variables or {}).get(kind[2:-1], {}).get("NSStringFormatValueTypeKey", "?")
        found[(int(position) if position else index, kind)] += 1
    return found


def check_plural(key: str, entry: dict) -> list[str]:
    problems = []
    if values(key) != values(entry["NSStringLocalizedFormatKey"], entry):
        problems.append(f"other values than in the text: {key!r}")
    for name, variable in entry.items():
        if not isinstance(variable, dict):
            continue
        missing = RUSSIAN_FORMS - variable.keys()
        if missing:
            problems.append(f"{name} has no {', '.join(sorted(missing))}: {key!r}")
    return problems


def check_app(keys: set[str]) -> list[str]:
    strings, plurals = table(RUSSIAN / "Localizable.strings"), table(RUSSIAN / "Localizable.stringsdict")
    wanted = {key for key in keys if needs_translation(key)}
    problems = [f"not translated: {key!r}" for key in sorted(wanted - strings.keys() - plurals.keys())]
    problems += [f"not in the code: {key!r}" for key in sorted((strings.keys() | plurals.keys()) - keys)]
    problems += [f"translated twice: {key!r}" for key in sorted(strings.keys() & plurals.keys())]
    problems += [f"other values than in the text: {key!r}" for key, text in strings.items() if values(key) != values(text)]
    for key, entry in plurals.items():
        problems += check_plural(key, entry)
    return problems


def check_core() -> list[str]:
    sources = [*(MAC.parent / "core" / "src").rglob("*.rs"), *(MAC / "Sources" / "OpenBoard").glob("*.swift")]
    code = "\n".join(path.read_text() for path in sources)
    # Rust joins a string's lines at a trailing backslash.
    code = re.sub(r"\\\n\s*", "", code).replace('\\"', '"').lower()
    problems = []
    for key, text in table(RUSSIAN / "Core.strings").items():
        count = key.count("%@")
        if any(position == 0 or position > count for position in (int(p or 0) for p, _ in VALUE.findall(text))):
            problems.append(f"Core.strings: other values than in the text: {key!r}")
        pieces = [piece.strip().lower() for piece in key.split("|")[-1].split("%@")]
        # Tile pictures are file names: "Gem stone" is gem_stone.
        if any(piece not in code and piece.replace(" ", "_") not in code for piece in pieces):
            problems.append(f"Core.strings: not in the code: {key!r}")
    return problems


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    keys = exported(Path(sys.argv[1]))
    if not keys:
        print(f"no exported texts in {sys.argv[1]}", file=sys.stderr)
        return 1
    problems = check_app(keys) + check_core()
    for problem in problems:
        print(f"error: {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
