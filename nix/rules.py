import ast
import io
import pathlib
import re
import sys
import tokenize
import tomllib

import yaml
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


SHELL_SEPARATORS = " \t\n;&|()`"
DATA_PATH = re.compile(r"(tests|benches)/data/.+")
SOURCE_SUFFIXES = {".rs", ".nix", ".sh", ".py", ".toml", ".yml", ".rst"}
FILES_WITHOUT_COMMENTS = {"LICENSE", "flake.lock", "Cargo.lock"}
GITIGNORE = "/result\n/target\n"
NIX_ESCAPES = {"n": "\n", "t": "\t", "r": "\r"}
INTERPOLATION_PLACEHOLDER = "x"


HEREDOC = re.compile(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_.-]*)\2")


def skip_heredocs(text, index, delimiters):
    length = len(text)
    for delimiter in delimiters:
        while index < length:
            end = text.find("\n", index)
            line_end = length if end < 0 else end
            line = text[index:line_end]
            index = line_end + 1
            if line.strip() == delimiter:
                break
    delimiters.clear()
    return min(index, length)


def shell_comments(text):
    quote = None
    heredocs = []
    index = 0
    length = len(text)
    while index < length:
        character = text[index]
        if quote == "'":
            if character == "'":
                quote = None
            index += 1
        elif quote is not None:
            if character == "\\":
                index += 2
                continue
            if character == quote[-1]:
                quote = None
            index += 1
        elif character == "\\":
            index += 2
        elif text.startswith("$'", index):
            quote = "$'"
            index += 2
        elif character in "'\"":
            quote = character
            index += 1
        elif text.startswith("<<<", index):
            index += 3
        elif heredoc := HEREDOC.match(text, index):
            heredocs.append(heredoc.group(3))
            index = heredoc.end()
        elif character == "\n" and heredocs:
            index = skip_heredocs(text, index + 1, heredocs)
        elif character == "#" and (index == 0 or text[index - 1] in SHELL_SEPARATORS):
            shebang = text.startswith("#!/", index) and text[:index].strip() == ""
            if not shebang:
                yield index
            end = text.find("\n", index)
            index = length if end < 0 else end
        else:
            index += 1


class NixString:
    def __init__(self, kind):
        self.kind = kind
        self.characters = []
        self.positions = []

    def add(self, characters, position):
        for character in characters:
            self.characters.append(character)
            self.positions.append(position)

    def comments(self):
        for index in shell_comments("".join(self.characters)):
            yield self.positions[index]


def starts_indented_string(text, index):
    if not text.startswith("''", index):
        return False
    if index == 0:
        return True
    previous = text[index - 1]
    return not (previous.isalnum() or previous in "_'-")


def nix_comments(text):
    stack = ["code"]
    index = 0
    length = len(text)
    while index < length:
        top = stack[-1]
        character = text[index]
        if isinstance(top, str):
            if character == "#":
                yield index
                end = text.find("\n", index)
                index = length if end < 0 else end
            elif text.startswith("/*", index):
                yield index
                end = text.find("*/", index + 2)
                index = length if end < 0 else end + 2
            elif character == '"':
                stack.append(NixString("string"))
                index += 1
            elif starts_indented_string(text, index):
                stack.append(NixString("indented"))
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
            continue
        if top.kind == "string":
            if character == "\\" and index + 1 < length:
                following = text[index + 1]
                top.add(NIX_ESCAPES.get(following, following), index)
                index += 2
                continue
            if character == '"':
                yield from top.comments()
                stack.pop()
                index += 1
                continue
        else:
            if text.startswith("''$", index):
                top.add("$", index)
                index += 3
                continue
            if text.startswith("'''", index):
                top.add("''", index)
                index += 3
                continue
            if text.startswith("''\\", index) and index + 3 < length:
                following = text[index + 3]
                top.add(NIX_ESCAPES.get(following, following), index)
                index += 4
                continue
            if text.startswith("''", index):
                yield from top.comments()
                stack.pop()
                index += 2
                continue
        if text.startswith("$${", index):
            top.add("$${", index)
            index += 3
        elif text.startswith("${", index):
            top.add(INTERPOLATION_PLACEHOLDER, index)
            stack.append("interpolation")
            index += 2
        else:
            top.add(character, index)
            index += 1


TOML_MULTILINE_DELIMITERS = ('"""', "'''")


def escaped(text, index):
    backslashes = 0
    while index - backslashes > 0 and text[index - backslashes - 1] == "\\":
        backslashes += 1
    return backslashes % 2 == 1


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
                if end < 0 or delimiter == "'''" or not escaped(text, end):
                    break
                end += 1
            if end < 0:
                index = length
            else:
                index = end + len(delimiter)
                extra_quotes = 0
                while extra_quotes < 2 and text.startswith(delimiter[0], index):
                    extra_quotes += 1
                    index += 1
        elif character == '"':
            index += 1
            while index < length and text[index] not in '"\n':
                index += 2 if text[index] == "\\" else 1
            index += 1
        elif character == "'":
            index += 1
            while index < length and text[index] not in "'\n":
                index += 1
            index += 1
        elif character == "#":
            yield index
            end = text.find("\n", index)
            index = length if end < 0 else end
        else:
            index += 1


SHELL_KEYS = {"run", "if"}
BLOCK_STYLES = ("|", ">")


def scalar_span(text, token):
    start = token.start_mark.index
    if token.style in BLOCK_STYLES:
        newline = text.find("\n", start)
        start = len(text) if newline < 0 else newline + 1
    return start, token.end_mark.index


def keyed_values(tokens):
    for index, key in enumerate(tokens[:-1]):
        if not (
            isinstance(key, yaml.ScalarToken)
            and isinstance(tokens[index + 1], yaml.ValueToken)
        ):
            continue
        position = index + 2
        while position < len(tokens) and isinstance(
            tokens[position], (yaml.AnchorToken, yaml.TagToken)
        ):
            position += 1
        if position < len(tokens) and isinstance(tokens[position], yaml.ScalarToken):
            yield key.value, tokens[position]


def yaml_comments(text):
    tokens = list(yaml.scan(text, Loader=yaml.SafeLoader))
    spans = [
        scalar_span(text, token)
        for token in tokens
        if isinstance(token, yaml.ScalarToken)
    ]
    for match in re.finditer("#", text):
        index = match.start()
        if index > 0 and text[index - 1] not in " \t\n":
            continue
        if any(start <= index < end for start, end in spans):
            continue
        yield index
    for key, value in keyed_values(tokens):
        if key in SHELL_KEYS:
            if next(shell_comments(value.value), None) is not None:
                yield value.start_mark.index
        elif value.style in BLOCK_STYLES:
            yield value.start_mark.index


def python_comments(text):
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        shebang = token.start == (1, 0) and token.string.startswith("#!/")
        if token.type == tokenize.COMMENT and not shebang:
            yield token.start[0]
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Expr) and (
            isinstance(node.value, ast.JoinedStr)
            or (
                isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, (str, bytes))
            )
        ):
            yield node.lineno


ATTRIBUTE_PROBLEMS = {
    "doc": "documentation attributes are not permitted",
    "path": "path attributes are not permitted",
}


def rust_problems(text):
    for token, index in rust_tokens(text):
        if token is None:
            yield index, "comments are not permitted"
        elif token == "unsafe":
            yield index, "unsafe code is not permitted"
        elif token == "include":
            yield index, "the include macro is not permitted"
        elif token in ATTRIBUTE_PROBLEMS:
            before = text[:index].rstrip()
            if before.endswith("r#"):
                before = before[:-2].rstrip()
            after = text[index + len(token) :].lstrip()
            if before.endswith(("[", "(", ",")) and after.startswith("="):
                yield index, ATTRIBUTE_PROBLEMS[token]


def offsets(scanner):
    def lines(text):
        for index in scanner(text):
            yield line_of(text, index)

    return lines


def python_block_comments(text):
    try:
        return list(python_comments(text))
    except (SyntaxError, tokenize.TokenError):
        return list(shell_comments(text))


def rust_block_comments(text):
    return [index for index, _ in rust_problems(text)]


SHELL_LANGUAGES = {"bash", "console", "fish", "sh", "shell", "shell-session", "zsh"}


def no_comments(_text):
    return iter(())


LITERAL_BLOCK_SCANNERS = {
    **dict.fromkeys(SHELL_LANGUAGES, shell_comments),
    "json": rust_block_comments,
    "nix": nix_comments,
    "python": python_block_comments,
    "rust": rust_block_comments,
    "toml": toml_comments,
    "text": no_comments,
    "yaml": yaml_comments,
}


RST_FORBIDDEN_DIRECTIVE = re.compile(r"\.\.\s+(?:\|[^|]*\|\s+)?(include|raw|unicode)::")


def rst_problems(path, text):
    tree = publish_doctree(
        text,
        source_path=str(path),
        settings_overrides={
            "halt_level": 5,
            "report_level": 5,
            "file_insertion_enabled": False,
            "raw_enabled": False,
        },
    )
    for match in RST_FORBIDDEN_DIRECTIVE.finditer(text):
        yield (
            line_of(text, match.start()),
            f"the {match.group(1)} directive is not permitted",
        )
    for comment in tree.findall(nodes.comment):
        yield comment.line or 0, "comments are not permitted"
    for raw in tree.findall(nodes.raw):
        yield raw.line or 0, "raw blocks are not permitted"
    for block in tree.findall(nodes.doctest_block):
        yield block.line or 0, "doctest blocks are not permitted"
    for block in tree.findall(nodes.math_block):
        yield block.line or 0, "math blocks are not permitted"
    for block in tree.findall(nodes.literal_block):
        languages = [name.lower() for name in block["classes"] if name != "code"]
        language = languages[0] if languages else "shell"
        scanner = LITERAL_BLOCK_SCANNERS.get(language)
        if scanner is None:
            yield block.line or 0, f"the check does not know the language {language}"
        elif next(iter(scanner(block.astext())), None) is not None:
            yield block.line or 0, "comments are not permitted"


COMMENT_SCANNERS = {
    ".nix": offsets(nix_comments),
    ".toml": offsets(toml_comments),
    ".sh": offsets(shell_comments),
    ".yml": offsets(yaml_comments),
    ".py": python_comments,
}


def check_file(path, relative, problems):
    suffix = path.suffix
    if DATA_PATH.fullmatch(relative):
        if suffix.lower() in SOURCE_SUFFIXES:
            problems.add(relative, 0, "source files are not permitted in data")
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
    if relative in FILES_WITHOUT_COMMENTS:
        return
    if relative == ".gitignore":
        if text != GITIGNORE:
            problems.add(relative, 1, ".gitignore must have only /result and /target")
    elif suffix == ".rs":
        for index, message in rust_problems(text):
            problems.add(relative, line_of(text, index), message)
    elif suffix == ".rst":
        for line, message in rst_problems(path, text):
            problems.add(relative, line, message)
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
    targets = [manifest.get("lib", {})]
    for kind in ("bin", "test", "bench", "example"):
        targets.extend(manifest.get(kind, []))
    for target in targets:
        target_path = target.get("path")
        if target_path is not None and (
            not target_path.endswith(".rs") or DATA_PATH.fullmatch(target_path)
        ):
            problems.add("Cargo.toml", 1, "a target path must be Rust code")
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
