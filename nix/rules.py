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
            yield None, index
            end = text.find("\n", index)
            index = length if end < 0 else end
            continue
        if text.startswith("/*", index):
            yield None, index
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


SHELL_SEPARATORS = " \t\n;&|()"
DATA_PATH = re.compile(r"(tests|benches)/data/.+")
FILES_WITHOUT_COMMENTS = {"LICENSE", "flake.lock", "Cargo.lock"}
GITIGNORE = "/result\n/target\n"


def is_comment_start(text, index, content_start):
    if index != content_start and text[index - 1] not in SHELL_SEPARATORS:
        return False
    line_start = max(text.rfind("\n", 0, index) + 1, content_start)
    at_line_start = text[line_start:index].strip(" \t") == ""
    return not (at_line_start and text.startswith("#!", index))


def nix_comments(text):
    stack = ["code"]
    content_start = 0
    index = 0
    length = len(text)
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
                content_start = index
            elif text.startswith("''", index):
                stack.append("indented")
                index += 2
                content_start = index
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
            continue
        if state == "string":
            if character == "\\":
                index += 2
                continue
            if character == '"':
                stack.pop()
                index += 1
                continue
        else:
            if text.startswith("''$", index) or text.startswith("'''", index):
                index += 3
                continue
            if text.startswith("''\\", index):
                index += 4
                continue
            if text.startswith("''", index):
                stack.pop()
                index += 2
                continue
        if text.startswith("$${", index):
            index += 3
        elif text.startswith("${", index):
            stack.append("interpolation")
            index += 2
        else:
            if character == "#" and is_comment_start(text, index, content_start):
                yield index
            index += 1


def shell_comments(text):
    quote = None
    index = 0
    length = len(text)
    while index < length:
        character = text[index]
        if quote == "'":
            if character == "'":
                quote = None
            index += 1
        elif quote == '"':
            if character == "\\":
                index += 2
                continue
            if character == '"':
                quote = None
            index += 1
        elif character == "\\":
            index += 2
        elif character in "'\"":
            quote = character
            index += 1
        elif character == "#" and is_comment_start(text, index, 0):
            yield index
            end = text.find("\n", index)
            index = length if end < 0 else end
        else:
            index += 1


TOML_MULTILINE_DELIMITERS = ('"""', "'''")


def toml_comments(text):
    index = 0
    length = len(text)
    while index < length:
        delimiter = next(
            (d for d in TOML_MULTILINE_DELIMITERS if text.startswith(d, index)), None
        )
        character = text[index]
        if delimiter is not None:
            end = index + len(delimiter)
            while True:
                end = text.find(delimiter, end)
                if end < 0 or delimiter == "'''" or text[end - 1] != "\\":
                    break
                end += 1
            index = length if end < 0 else end + len(delimiter)
        elif character == '"':
            index += 1
            while index < length and text[index] not in '"\n':
                index += 2 if text[index] == "\\" else 1
            index += 1
        elif character == "'":
            end = text.find("'", index + 1)
            index = length if end < 0 else end + 1
        elif character == "#":
            yield index
            end = text.find("\n", index)
            index = length if end < 0 else end
        else:
            index += 1


def yaml_comments(text):
    for line_number, line in enumerate(text.split("\n"), start=1):
        quote = None
        column = 0
        while column < len(line):
            character = line[column]
            if quote == '"':
                if character == "\\":
                    column += 2
                    continue
                if character == '"':
                    quote = None
            elif quote == "'":
                if line.startswith("''", column):
                    column += 2
                    continue
                if character == "'":
                    quote = None
            elif character in "'\"" and (column == 0 or line[column - 1] in " :[{,-"):
                quote = character
            elif character == "#" and (column == 0 or line[column - 1] in " \t"):
                yield line_number
                break
            column += 1


def python_comments(text):
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type == tokenize.COMMENT:
            yield token.start[0]


def offsets(scanner):
    def lines(text):
        for index in scanner(text):
            yield line_of(text, index)

    return lines


LITERAL_BLOCK_SCANNERS = {
    "bash": shell_comments,
    "console": shell_comments,
    "shell": shell_comments,
    "sh": shell_comments,
    "nix": nix_comments,
    "toml": toml_comments,
}


def rst_comments(path, text):
    tree = publish_doctree(
        text,
        source_path=str(path),
        settings_overrides={"halt_level": 5, "report_level": 5},
    )
    for comment in tree.findall(nodes.comment):
        yield comment.line or 0
    for block in tree.findall(nodes.literal_block):
        for language in block["classes"]:
            scanner = LITERAL_BLOCK_SCANNERS.get(language)
            if scanner is not None and next(scanner(block.astext()), None) is not None:
                yield block.line or 0


COMMENT_SCANNERS = {
    ".nix": offsets(nix_comments),
    ".toml": offsets(toml_comments),
    ".sh": offsets(shell_comments),
    ".yml": yaml_comments,
    ".py": python_comments,
}


def check_rust(relative, text, problems):
    for token, index in rust_tokens(text):
        if token is None:
            problems.add(relative, line_of(text, index), "comments are not permitted")
        elif token == "unsafe":
            problems.add(relative, line_of(text, index), "unsafe code is not permitted")


def check_file(path, relative, problems):
    if DATA_PATH.fullmatch(relative):
        return
    data = path.read_bytes()
    if any(byte > 0x7F for byte in data):
        first = next(index for index, byte in enumerate(data) if byte > 0x7F)
        problems.add(
            relative,
            line_of(data[:first].decode("utf-8", "replace"), first),
            "a character is not ASCII",
        )
        return
    text = data.decode("ascii")
    suffix = path.suffix
    if relative in FILES_WITHOUT_COMMENTS:
        return
    if relative == ".gitignore":
        if text != GITIGNORE:
            problems.add(relative, 1, ".gitignore must have only /result and /target")
    elif suffix == ".rs":
        check_rust(relative, text, problems)
    elif suffix == ".rst":
        for line in rst_comments(path, text):
            problems.add(relative, line, "comments are not permitted")
    elif suffix in COMMENT_SCANNERS:
        for line in COMMENT_SCANNERS[suffix](text):
            problems.add(relative, line, "comments are not permitted")
    else:
        problems.add(relative, 0, "the comment check does not know this file type")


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
        relative = path.relative_to(root).as_posix()
        if not relative.isascii():
            problems.add(relative, 0, "the file name is not ASCII")
        if path.is_symlink():
            problems.add(relative, 0, "symbolic links are not permitted")
            continue
        if not path.is_file():
            continue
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
