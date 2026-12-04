import io
import pathlib
import re
import sys
import tokenize
import tomllib

from docutils import nodes
from docutils.core import publish_doctree

ALLOWED_PATHS = [
    r"flake\.nix",
    r"flake\.lock",
    r"\.gitignore",
    r"Cargo\.toml",
    r"Cargo\.lock",
    r"\.cargo/config\.toml",
    r"src/.+\.rs",
    r"tests/.+",
    r"benches/.+",
    r"nix/.+",
    r"README\.rst",
    r"DEVELOPING\.rst",
    r"LICENSE",
    r"\.github/workflows/[^/]+\.yml",
    r"\.github/dependabot\.yml",
]

RUST_CHARACTER = re.compile(
    r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^\\'\n])'"
)
RUST_RAW_STRING = re.compile(r'(?:b|c)?r(#*)"')
RUST_STRING_PREFIX = re.compile(r'(?:b|c)?"')
RUST_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class Problems:
    def __init__(self):
        self.messages = []

    def add(self, path, line, message):
        self.messages.append(f"{path}:{line}: {message}")


def line_of(text, index):
    return text.count("\n", 0, index) + 1


def rust_tokens(text):
    index = 0
    length = len(text)
    while index < length:
        if text.startswith("//", index):
            yield "comment", index
            end = text.find("\n", index)
            index = length if end < 0 else end
            continue
        if text.startswith("/*", index):
            yield "comment", index
            depth = 0
            while index < length:
                if text.startswith("/*", index):
                    depth += 1
                    index += 2
                elif text.startswith("*/", index):
                    depth -= 1
                    index += 2
                    if depth == 0:
                        break
                else:
                    index += 1
            continue
        raw = RUST_RAW_STRING.match(text, index)
        if raw and (
            index == 0 or not (text[index - 1].isalnum() or text[index - 1] == "_")
        ):
            terminator = '"' + raw.group(1)
            end = text.find(terminator, raw.end())
            index = length if end < 0 else end + len(terminator)
            continue
        string = RUST_STRING_PREFIX.match(text, index)
        if string and (
            index == 0 or not (text[index - 1].isalnum() or text[index - 1] == "_")
        ):
            index = string.end()
            while index < length and text[index] != '"':
                index += 2 if text[index] == "\\" else 1
            index += 1
            continue
        character = RUST_CHARACTER.match(text, index)
        if character:
            index = character.end()
            continue
        identifier = RUST_IDENTIFIER.match(text, index)
        if identifier:
            yield identifier.group(0), index
            index = identifier.end()
            continue
        index += 1


def nix_comments(text):
    stack = ["code"]
    index = 0
    length = len(text)
    line_start = True
    while index < length:
        state = stack[-1]
        character = text[index]
        if state in ("code", "brace", "interpolation"):
            if character == "#":
                yield index
                end = text.find("\n", index)
                index = length if end < 0 else end
            elif text.startswith("/*", index):
                yield index
                end = text.find("*/", index + 2)
                index = length if end < 0 else end + 2
            elif character == '"':
                stack.append("string")
                index += 1
            elif text.startswith("''", index):
                stack.append("indented")
                line_start = False
                index += 2
            elif text.startswith("${", index):
                stack.append("interpolation")
                index += 2
            elif character == "{":
                stack.append("brace")
                index += 1
            elif character == "}":
                if len(stack) > 1:
                    stack.pop()
                index += 1
            else:
                index += 1
        elif state == "string":
            if character == "\\":
                index += 2
            elif text.startswith("$${", index):
                index += 3
            elif text.startswith("${", index):
                stack.append("interpolation")
                index += 2
            elif character == '"':
                stack.pop()
                index += 1
            else:
                index += 1
        else:
            if text.startswith("''$", index) or text.startswith("'''", index):
                index += 3
            elif text.startswith("''\\", index):
                index += 4
            elif text.startswith("''", index):
                stack.pop()
                index += 2
            elif text.startswith("$${", index):
                index += 3
            elif text.startswith("${", index):
                stack.append("interpolation")
                index += 2
            elif character == "\n":
                line_start = True
                index += 1
            elif character in " \t":
                index += 1
            else:
                if line_start and character == "#" and not text.startswith("#!", index):
                    yield index
                line_start = False
                index += 1


def hash_comments(text, quotes):
    quote = None
    index = 0
    length = len(text)
    while index < length:
        character = text[index]
        if quote:
            if character == "\\" and quote == '"':
                index += 2
                continue
            if character == quote:
                quote = None
            index += 1
            continue
        if character in quotes:
            quote = character
        elif character == "#" and (index == 0 or text[index - 1] in " \t\n"):
            if not text.startswith("#!", index) or index != 0:
                yield index
            end = text.find("\n", index)
            index = length if end < 0 else end
            continue
        index += 1


def yaml_comments(text):
    for line_number, line in enumerate(text.split("\n"), start=1):
        quote = None
        for column, character in enumerate(line):
            if quote:
                if character == quote:
                    quote = None
                continue
            if character in "'\"" and (column == 0 or line[column - 1] in " :[{,-"):
                quote = character
            elif character == "#" and (column == 0 or line[column - 1] in " \t"):
                yield line_number
                break


def python_comments(text):
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type == tokenize.COMMENT:
            yield token.start[0]


def rst_comments(path, text):
    tree = publish_doctree(
        text,
        source_path=str(path),
        settings_overrides={"halt_level": 5, "report_level": 5},
    )
    for comment in tree.findall(nodes.comment):
        yield comment.line or 0


def check_file(path, relative, problems):
    data = path.read_bytes()
    if any(byte > 0x7F for byte in data):
        problems.add(
            relative,
            line_of(
                data.decode("utf-8", "replace"),
                next(i for i, b in enumerate(data) if b > 0x7F),
            ),
            "a character is not ASCII",
        )
        return
    text = data.decode("ascii")
    name = path.name
    suffix = path.suffix
    if relative == "Cargo.lock":
        return
    if suffix == ".rs":
        for token, index in rust_tokens(text):
            if token == "comment":
                problems.add(
                    relative, line_of(text, index), "comments are not permitted"
                )
            elif token == "unsafe":
                problems.add(
                    relative, line_of(text, index), "unsafe code is not permitted"
                )
    elif suffix == ".nix":
        for index in nix_comments(text):
            problems.add(relative, line_of(text, index), "comments are not permitted")
    elif suffix in (".toml", ".sh"):
        for index in hash_comments(text, "\"'"):
            problems.add(relative, line_of(text, index), "comments are not permitted")
    elif suffix in (".yml", ".yaml"):
        for line in yaml_comments(text):
            problems.add(relative, line, "comments are not permitted")
    elif suffix == ".py":
        for line in python_comments(text):
            problems.add(relative, line, "comments are not permitted")
    elif suffix == ".rst":
        for line in rst_comments(path, text):
            problems.add(relative, line, "comments are not permitted")
    elif name == ".gitignore" and text != "/result\n/target\n":
        problems.add(relative, 1, ".gitignore must have only /result and /target")


def check_cargo(root, problems):
    manifest = tomllib.loads((root / "Cargo.toml").read_text())
    if manifest.get("lints", {}).get("rust", {}).get("unsafe_code") != "forbid":
        problems.add("Cargo.toml", 1, "lints.rust.unsafe_code must be forbid")
    if manifest.get("package", {}).get("build") is not False:
        problems.add("Cargo.toml", 1, "package.build must be false")
    if manifest.get("workspace") is not None:
        problems.add("Cargo.toml", 1, "a workspace is not permitted")
    config = tomllib.loads((root / ".cargo" / "config.toml").read_text())
    if config.get("registry", {}).get("global-min-publish-age") != "2 days":
        problems.add(".cargo/config.toml", 1, "the minimum publish age must be 2 days")
    if config.get("resolver", {}).get("incompatible-publish-age") != "deny":
        problems.add(".cargo/config.toml", 1, "new versions must be denied")


def main():
    root = pathlib.Path(sys.argv[1])
    problems = Problems()
    allowed = [re.compile(pattern) for pattern in ALLOWED_PATHS]
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if not relative.isascii():
            problems.add(relative, 0, "the file name is not ASCII")
        if not any(pattern.fullmatch(relative) for pattern in allowed):
            problems.add(relative, 0, "this file is not permitted in a commit")
        if path.name == "build.rs":
            problems.add(relative, 0, "a build.rs file is not permitted")
        check_file(path, relative, problems)
    check_cargo(root, problems)
    for message in problems.messages:
        print(message)
    sys.exit(1 if problems.messages else 0)


if __name__ == "__main__":
    main()
