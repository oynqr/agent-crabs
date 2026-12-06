import ast
import hashlib
import io
import pathlib
import re
import sys
import textwrap
import tokenize
import tomllib

import yaml
from docutils import nodes
from docutils.core import publish_doctree
from docutils.frontend import get_default_settings
from docutils.parsers.rst import Parser
from docutils.utils import new_document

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

RUST_RAW_STRING = re.compile(r'(?:b|c)?r(#*)"')
RUST_STRING_PREFIX = re.compile(r'(?:b|c)?"')
RUST_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
RUST_NUMBER = re.compile(r"[0-9][0-9A-Za-z_]*(?:\.[0-9][0-9A-Za-z_]*)?")
RUST_BRACES = "{}"
RUST_RAW_IDENTIFIER = re.compile(r"r#[A-Za-z_][A-Za-z0-9_]*")
RUST_SHEBANG = "#!"
RUST_INNER_ATTRIBUTE = "#!["
RUST_CONTROL_CHARACTER = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def is_identifier_start(character):
    return character.isascii() and (character.isalpha() or character == "_")


def is_identifier_continue(character):
    return character.isascii() and (character.isalnum() or character == "_")


def single_quoted_end(text, index):
    length = len(text)
    if index + 1 < length and text[index + 1] == "'" and text[index] != "\\":
        return index + 2
    while index < length:
        character = text[index]
        if character == "'":
            return index + 1
        if character == "/":
            return index
        if character == "\n" and text[index + 1 : index + 2] != "'":
            return index
        index += 2 if character == "\\" else 1
    return index


def lifetime_or_character(text, index):
    first = text[index + 1 : index + 2]
    second = text[index + 2 : index + 3]
    third = text[index + 3 : index + 4]
    can_be_lifetime = second != "'" and (
        is_identifier_start(first) or (first.isascii() and first.isdigit())
    )
    if not can_be_lifetime:
        return None, single_quoted_end(text, index + 1)
    if first == "r" and second == "#" and is_identifier_start(third):
        end = index + 4
        while end < len(text) and is_identifier_continue(text[end]):
            end += 1
        return text[index + 1 : end], end
    end = index + 2
    while end < len(text) and is_identifier_continue(text[end]):
        end += 1
    if text[end : end + 1] == "'":
        return None, end + 1
    return text[index + 1 : end], end


def shebang_length(text):
    if not text.startswith(RUST_SHEBANG) or text.startswith(RUST_INNER_ATTRIBUTE):
        return 0
    end = text.find("\n")
    return len(text) if end < 0 else end


class Problems:
    def __init__(self):
        self.messages = []

    def add(self, path, line, message):
        self.messages.append(f"{path}:{line}: {message}")


def line_of(text, index):
    return text.count("\n", 0, index) + 1


def rust_lexemes(text, index=0):
    length = len(text)
    index = max(index, shebang_length(text))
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
        raw_identifier = RUST_RAW_IDENTIFIER.match(text, index)
        if raw_identifier:
            yield raw_identifier.group(0), index
            index = raw_identifier.end()
            continue
        raw = RUST_RAW_STRING.match(text, index)
        if raw:
            terminator = '"' + raw.group(1)
            end = text.find(terminator, raw.end())
            index = length if end < 0 else end + len(terminator)
            continue
        string = RUST_STRING_PREFIX.match(text, index)
        if string:
            index = string.end()
            while index < length and text[index] != '"':
                index += 2 if text[index] == "\\" else 1
            index += 1
            continue
        if text.startswith("b'", index):
            index = single_quoted_end(text, index + 2)
            continue
        if text[index] == "'":
            lifetime, end = lifetime_or_character(text, index)
            if lifetime is not None:
                yield lifetime, index + 1
            index = end
            continue
        number = RUST_NUMBER.match(text, index)
        if number:
            index = number.end()
            continue
        identifier = RUST_IDENTIFIER.match(text, index)
        if identifier:
            yield identifier.group(0), index
            index = identifier.end()
            continue
        if text[index] in RUST_BRACES:
            yield text[index], index
        index += 1


def rust_tokens(text):
    for token, index in rust_lexemes(text):
        if token is None or token not in RUST_BRACES:
            yield token, index


SHELL_SEPARATORS = " \t\n;&|()`"
COMMAND_SEPARATORS = "\n;&|(`"
DATA_PATH = re.compile(r"(tests|benches)/data/.+")
DATA_SUFFIXES = {
    "",
    ".bin",
    ".cbor",
    ".fp",
    ".hex",
    ".json",
    ".pem",
    ".pub",
    ".sig",
    ".txt",
}
FILES_WITHOUT_COMMENTS = {"flake.lock"}
CARGO_LOCK_HEADER = (
    "# This file is automatically @generated by Cargo.\n"
    "# It is not intended for manual editing.\n"
)
LICENSE_SHA256 = "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"
PYTHON_COMMAND = re.compile(r"(?:python|pypy)3?(?:\.[0-9]+)?")
SHELL_CODE_COMMANDS = {"eval", "trap"}
ANSI_C_ESCAPES = {"n": "\n", "t": "\t", "\\": "\\", "'": "'", '"': '"'}
SHEBANG = re.compile(r"#!(?:/|x)\S*(?:[ \t]+\S+)?[ \t]*(?:\n|$)")
PYTHON_CODE_OPTION = re.compile(r"-[A-Za-z]*c")
SHELL_CODE_OPTION = re.compile(r"-[A-Za-z]*c[A-Za-z]*")
SHELL_COMMANDS = {"bash", "dash", "sh", "zsh"}
PROGRAM_COMMANDS = {"awk", "gawk", "jq", "perl"}
SED_TEXT_COMMANDS = set("aicrRwWe")
SED_LABEL_COMMANDS = set("btT:")
SED_SEPARATORS = set(" \t\n;{}!,")
OPTIONS_WITH_ARGUMENT = {
    "-F",
    "-v",
    "-f",
    "--arg",
    "--argjson",
    "--rawfile",
    "--slurpfile",
}
OPTIONS_WITH_NAMED_ARGUMENT = {"--arg", "--argjson", "--rawfile", "--slurpfile"}
FAIL_CLOSED_PREFIXES = set(";&|(`")
GITIGNORE = "/result\n/target\n"
NIX_ESCAPES = {"n": "\n", "t": "\t", "r": "\r"}
INTERPOLATION_PLACEHOLDER = "x"


HEREDOC = re.compile(
    r"<<(?P<strip>-?)[ \t]*\\?(?P<quote>['\"]?)"
    r"(?P<word>[A-Za-z_][A-Za-z0-9_.-]*)(?P=quote)"
)
NIX_PYTHON_ATTRIBUTE = re.compile(
    r"(?:(?:^|[^A-Za-z0-9_'-])testScript\s*=\s*(?:\{[^{}]*\}\s*:\s*)?"
    r"|write(?:Python|PyPy)3(?:Bin)?\s+\"[^\"]*\"\s*(?:\{[^{}]*\}|[A-Za-z0-9_.]+)\s*)"
    r"(?:with\s+[A-Za-z0-9_.]+\s*;\s*)*$"
)
CHECKOUT_PIN = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}")


def fail_closed_comments(text):
    for index, character in enumerate(text):
        if character == "#" and (
            index == 0
            or text[index - 1].isspace()
            or text[index - 1] in FAIL_CLOSED_PREFIXES
        ):
            yield index


def skip_delimited(text, index, delimiter):
    while index < len(text) and text[index] != delimiter:
        index += 2 if text[index] == "\\" else 1
    return index + 1


def sed_comments(text):
    index = 0
    length = len(text)
    while index < length:
        character = text[index]
        if character == "#":
            yield index
            end = text.find("\n", index)
            index = length if end < 0 else end
        elif character in SED_SEPARATORS or character.isdigit() or character == "$":
            index += 1
        elif character == "/":
            index = skip_delimited(text, index + 1, "/")
        elif character == "\\" and index + 1 < length:
            index = skip_delimited(text, index + 2, text[index + 1])
        elif character in "sy" and index + 1 < length:
            delimiter = text[index + 1]
            index = skip_delimited(text, index + 2, delimiter)
            index = skip_delimited(text, index, delimiter)
            while index < length and text[index] not in SED_SEPARATORS:
                index += 1
        elif character in SED_TEXT_COMMANDS:
            end = text.find("\n", index)
            index = length if end < 0 else end
        elif character in SED_LABEL_COMMANDS:
            index += 1
            while index < length and text[index] not in ";\n":
                index += 1
        else:
            index += 1


def python_offsets(text):
    try:
        lines = sorted(set(python_comments(textwrap.dedent(text))))
    except (SyntaxError, tokenize.TokenError):
        yield from fail_closed_comments(text)
        return
    starts = [0] + [
        index + 1 for index, character in enumerate(text) if character == "\n"
    ]
    for line in lines:
        yield starts[min(line, len(starts)) - 1]


def command_words(text):
    return [
        word.strip("\"'${}").rsplit("/", 1)[-1]
        for word in text.split()
        if word not in ("\\", "\\\n")
    ]


def is_option_argument(text, command_start, index):
    word_start = max(
        text.rfind(" ", command_start, index), text.rfind("\t", command_start, index)
    )
    prefix = text[word_start + 1 : index]
    if prefix:
        return prefix in OPTIONS_WITH_ARGUMENT
    words = text[command_start:index].split()
    if words and words[-1] in OPTIONS_WITH_ARGUMENT:
        return True
    return len(words) >= 2 and words[-2] in OPTIONS_WITH_NAMED_ARGUMENT


def has_python(words):
    return any(PYTHON_COMMAND.fullmatch(word) for word in words)


def heredoc_scanner(words):
    if has_python(words):
        return python_offsets
    if SHELL_COMMANDS.intersection(words):
        return shell_comments
    return fail_closed_comments


def has_code_option(words):
    return any(PYTHON_CODE_OPTION.fullmatch(word) for word in words)


def quoted_program_scanner(words):
    if has_python(words) and has_code_option(words):
        return python_offsets
    if SHELL_COMMANDS.intersection(words) and any(
        SHELL_CODE_OPTION.fullmatch(word) for word in words
    ):
        return shell_comments
    if SHELL_CODE_COMMANDS.intersection(words):
        return shell_comments
    if PROGRAM_COMMANDS.intersection(words):
        return fail_closed_comments
    if "sed" in words:
        return sed_comments
    return None


def here_string_scanner(words):
    if has_python(words):
        return python_offsets
    if SHELL_COMMANDS.intersection(words):
        return shell_comments
    return None


def ansi_c_comments(scanner):
    def scan(text):
        characters = []
        positions = []
        index = 0
        while index < len(text):
            if text[index] == "\\" and text[index + 1 : index + 2] in ANSI_C_ESCAPES:
                characters.append(ANSI_C_ESCAPES[text[index + 1]])
                positions.append(index)
                index += 2
            else:
                characters.append(text[index])
                positions.append(index)
                index += 1
        for offset in scanner("".join(characters)):
            if positions:
                yield positions[min(offset, len(positions) - 1)]

    return scan


def line_rest(text, index):
    end = text.find("\n", index)
    return text[index : len(text) if end < 0 else end]


def scan_heredocs(text, index, heredocs):
    length = len(text)
    for start, delimiter, strip, scanner in heredocs:
        body_start = index
        while True:
            if index >= length:
                yield start
                break
            end = text.find("\n", index)
            line_end = length if end < 0 else end
            line = text[index:line_end]
            if (line.lstrip("\t") if strip else line) == delimiter:
                for offset in scanner(text[body_start:index]):
                    yield body_start + offset
                index = line_end + 1
                break
            index = line_end + 1
    heredocs.clear()
    return min(index, length)


def arithmetic_end(text, index):
    depth = 0
    for position in range(index, len(text)):
        if text[position] == "(":
            depth += 1
        elif text[position] == ")":
            depth -= 1
            if depth == 0:
                return position + 1
    return len(text)


def arithmetic_comments(text, index):
    end = arithmetic_end(text, index)
    for offset in fail_closed_comments(text[index:end]):
        yield index + offset
    return end


def shell_comments(text):
    quote = None
    quote_start = 0
    program_scanner = None
    heredocs = []
    command_start = 0
    substitutions = []
    here_string = None
    index = 0
    length = len(text)
    while index < length:
        character = text[index]
        if quote is not None and quote != "'" and character == "\\":
            index += 2
        elif quote is not None and character == quote[-1]:
            quote = None
            if program_scanner is not None:
                for offset in program_scanner(text[quote_start:index]):
                    yield quote_start + offset
                program_scanner = None
            index += 1
        elif quote == '"' and text.startswith("$(", index):
            substitutions.append((command_start, quote, quote_start, program_scanner))
            quote = None
            program_scanner = None
            index += 2
            command_start = index
        elif quote is not None:
            index += 1
        elif character == "\\":
            index += 2
        elif text.startswith("$'", index) or character in "'\"":
            opening = 2 if character == "$" else 1
            quote = text[index : index + opening]
            quote_start = index + opening
            if here_string is not None and here_string[0] == index:
                program_scanner = here_string[1]
            elif is_option_argument(text, command_start, index):
                program_scanner = None
            else:
                program_scanner = quoted_program_scanner(
                    command_words(text[command_start:index])
                )
            if quote == "$'" and program_scanner is not None:
                program_scanner = ansi_c_comments(program_scanner)
            here_string = None
            index += opening
        elif text.startswith("$((", index):
            index = yield from arithmetic_comments(text, index + 1)
        elif text.startswith("((", index) and (
            index == 0 or text[index - 1] in SHELL_SEPARATORS
        ):
            index = yield from arithmetic_comments(text, index)
        elif text.startswith("<<<", index):
            words = command_words(text[command_start:index])
            index += 3
            while index < length and text[index] in " \t":
                index += 1
            here_string = (index, here_string_scanner(words))
        elif heredoc := HEREDOC.match(text, index):
            words = command_words(text[command_start:index])
            words += command_words(line_rest(text, heredoc.end()))
            heredocs.append(
                (
                    index,
                    heredoc.group("word"),
                    heredoc.group("strip") == "-",
                    heredoc_scanner(words),
                )
            )
            index = heredoc.end()
        elif character == "\n" and heredocs:
            index = yield from scan_heredocs(text, index + 1, heredocs)
            command_start = index
        elif text.startswith("$(", index):
            substitutions.append((command_start, None, quote_start, None))
            index += 2
            command_start = index
        elif character == ")" and substitutions:
            command_start, quote, quote_start, program_scanner = substitutions.pop()
            index += 1
        elif character in COMMAND_SEPARATORS:
            index += 1
            command_start = index
        elif character == "#" and (index == 0 or text[index - 1] in SHELL_SEPARATORS):
            shebang = SHEBANG.match(text, index) and text[:index].strip() == ""
            if not shebang:
                yield index
            end = text.find("\n", index)
            index = length if end < 0 else end
        else:
            index += 1
    if heredocs:
        yield from scan_heredocs(text, length, heredocs)
    if quote is not None:
        yield length - 1 if length else 0


class NixString:
    def __init__(self, kind, python=False):
        self.kind = kind
        self.python = python
        self.characters = []
        self.positions = []

    def add(self, characters, position):
        for character in characters:
            self.characters.append(character)
            self.positions.append(position)

    def dedented(self):
        lines = [[]]
        for character, position in zip(self.characters, self.positions):
            lines[-1].append((character, position))
            if character == "\n":
                lines.append([])
        indents = [
            len(line) - len(stripped)
            for line in lines
            if (stripped := "".join(c for c, _ in line).lstrip(" ")).strip()
        ]
        indent = min(indents, default=0)
        pairs = []
        for line in lines:
            spaces = 0
            while spaces < min(indent, len(line)) and line[spaces][0] == " ":
                spaces += 1
            pairs.extend(line[spaces:])
        return "".join(c for c, _ in pairs), [p for _, p in pairs]

    def comments(self):
        if self.kind == "indented":
            text, positions = self.dedented()
        else:
            text, positions = "".join(self.characters), self.positions
        scanner = python_offsets if self.python else shell_comments
        for index in scanner(text):
            if positions:
                yield positions[min(index, len(positions) - 1)]


def is_python_attribute(text, index):
    return NIX_PYTHON_ATTRIBUTE.search(text, max(0, index - 200), index) is not None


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
                stack.append(NixString("string", is_python_attribute(text, index)))
                index += 1
            elif starts_indented_string(text, index):
                stack.append(NixString("indented", is_python_attribute(text, index)))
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


UNSAFE_SCOPE_FILE = "src/dialog.rs"
FORBID_UNSAFE = "forbid("
CRATE_ROOT = re.compile(r"src/main\.rs|(?:tests|benches)/(?:[^/]+|[^/]+/main)\.rs")
CRATE_ROOT_FORBID = "#![forbid(unsafe_code)]\n"
LIBRARY_ROOT = "src/lib.rs"
LIBRARY_MODULE = re.compile(r"(#\[forbid\(unsafe_code\)\]\n)?pub mod (\w+);\n")
BRIDGE_CRATE = "qtbridge"
BRIDGE_SCOPE = "\nmod bridge {\n"
BRIDGE_NAMES = {"QApp", "QVariantConvertible", "qobject"}
GUI_LIBRARY = "cxx_qt_lib"
GUI_LIBRARY_NAMES = {"QGuiApplication", "QString"}
DIALOG_PATHS = {BRIDGE_CRATE: BRIDGE_NAMES, GUI_LIBRARY: GUI_LIBRARY_NAMES}
BRIDGE_ATTRIBUTES = {"qobject", "qslot"}
BRIDGE_OBJECT = "qobject"
PATH_NAME = re.compile(r"\s*::\s*([A-Za-z_][A-Za-z0-9_]*)")
MACRO_CALL = re.compile(r"\s*!\s*[(\[{]")
MACRO_NAMES = {
    "assert",
    "assert_eq",
    "assert_ne",
    "criterion_group",
    "criterion_main",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "env",
    "eprintln",
    "format",
    "format_args",
    "include_bytes",
    "include_str",
    "matches",
    "panic",
    "println",
    "unreachable",
    "vec",
    "write",
    "writeln",
}
PREFIX_KEYWORDS = {"if", "while", "match", "return", "in", "else", "let", "break"}
MACRO_PATHS = {"rustix::cmsg_space"}
PATH_SEGMENT_END = re.compile(r"[A-Za-z_][A-Za-z0-9_]*$")
PATH_LOOKBEHIND = 200
RAW_IDENTIFIER = "r#"
USE_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|::|[{}*,]")
USE_RENAME = "_"
GLOB_PATHS = {"super"}
STANDARD_ROOTS = {"std", "core", "alloc"}
CRATE_MACROS = {"criterion": {"criterion_group", "criterion_main"}}
ATTRIBUTE_NAMES = {
    "arg",
    "cfg",
    "command",
    "default",
    "derive",
    "expect",
    "forbid",
    "ignore",
    "qobject",
    "qslot",
    "repr",
    "test",
    "value",
}
DERIVE_NAMES = {
    "Args",
    "Clone",
    "Copy",
    "Debug",
    "Default",
    "Eq",
    "Hash",
    "Ord",
    "PartialEq",
    "PartialOrd",
    "Parser",
    "Subcommand",
    "ValueEnum",
}
DERIVE_LIST = re.compile(r"\s*\(([^()]*)\)")
BANNED_TOKENS = {
    "macro_rules": "macro_rules is not permitted",
    "include_modules": "the include_modules macro is not permitted",
    "extern": "extern items are not permitted",
}
DIALOG_MODULE_FILE = re.compile(r"\bmod\s+\w+\s*;")
BRIDGE_INTERNALS = (
    "qtbridge_runtime",
    "qtbridge_interfaces",
    "qtbridge_type_lib",
    "qtbridge_gen",
    "cxx_qt",
    "QObjectHolder",
)


def library_root_problems(text):
    position = 0
    while position < len(text):
        match = LIBRARY_MODULE.match(text, position)
        if match is None:
            yield position, "src/lib.rs may have only module declarations"
            return
        forbidden = match.group(1) is not None
        if forbidden == (match.group(2) == "dialog"):
            yield position, "each module except dialog must forbid unsafe_code"
        position = match.end()


def block_end(text, opening):
    depth = 0
    for token, index in rust_lexemes(text, opening):
        if token == "{":
            depth += 1
        elif token == "}":
            depth -= 1
            if depth == 0:
                return index
    return len(text)


def skip_space(text, index):
    while index < len(text) and text[index].isspace():
        index += 1
    return index


def crate_names():
    names = DEPENDENCIES | DEV_DEPENDENCIES
    return {name.replace("-", "_") for name in names} | STANDARD_ROOTS | {"agent_crabs"}


def skip_space_back(text, index):
    while index > 0 and text[index - 1].isspace():
        index -= 1
    return index


def path_start(text, index):
    start = index
    while True:
        before = skip_space_back(text, start)
        if text[max(0, before - len("::")) : before] != "::":
            return start
        before = skip_space_back(text, before - len("::"))
        segment = PATH_SEGMENT_END.search(
            text, max(0, before - PATH_LOOKBEHIND), before
        )
        if segment is None:
            return start
        start = segment.start()


def attribute_root(text, index):
    before = skip_space_back(text, index)
    rooted = text[max(0, before - len("::")) : before] == "::"
    if rooted:
        before = skip_space_back(text, before - len("::"))
    return before, rooted


def is_attribute(text, index):
    before, _ = attribute_root(text, index)
    if before == 0 or text[before - 1] != "[":
        return False
    before = skip_space_back(text, before - 1)
    if before > 0 and text[before - 1] == "!":
        before = skip_space_back(text, before - 1)
    return before > 0 and text[before - 1] == "#"


def use_items(tokens, position, prefix, items):
    path = list(prefix)
    while position < len(tokens):
        token = tokens[position]
        if token == "{":
            position += 1
            while position < len(tokens) and tokens[position] != "}":
                position = use_items(tokens, position, path, items)
                if position < len(tokens) and tokens[position] == ",":
                    position += 1
            return position + 1
        if token == "*":
            items.append((path, "*", None))
            return position + 1
        if token == "::":
            position += 1
            continue
        if token in (",", "}"):
            return position
        path = [*path, token]
        position += 1
        if position < len(tokens) and tokens[position] == "as":
            rename = tokens[position + 1] if position + 1 < len(tokens) else ""
            items.append((path, token, rename))
            return position + 2
        if position >= len(tokens) or tokens[position] in (",", "}"):
            items.append((path, token, None))
            return position
    return position


def use_problems(text, index):
    body_end = text.find(";", index)
    body = text[index + len("use") : len(text) if body_end < 0 else body_end]
    items = []
    tokens = USE_TOKEN.findall(body)
    position = 0
    while position < len(tokens):
        position = use_items(tokens, position, [], items)
        if position < len(tokens) and tokens[position] in (",", "}"):
            position += 1
    for path, leaf, rename in items:
        root = path[0] if path else ""
        if rename is not None and rename != USE_RENAME:
            yield index, "use may rename an item only to _"
        if leaf == "*" and "::".join(path) not in GLOB_PATHS:
            yield index, "this glob import is not permitted"
        imported = path[-2] if leaf == "self" and len(path) > 1 else leaf
        if imported in crate_names():
            yield index, "use may not import a whole crate"
        if leaf in MACRO_NAMES and not (
            root in STANDARD_ROOTS or leaf in CRATE_MACROS.get(root, ())
        ):
            yield index, f"{leaf} may be imported only from the standard library"


def attribute_problems(text, token, end, rooted):
    if rooted:
        return [f"the attribute path ::{token} is not permitted"]
    if PATH_NAME.match(text, end):
        return [f"the attribute path {token} is not permitted"]
    if token not in ATTRIBUTE_NAMES:
        return [f"the attribute {token} is not permitted"]
    if token != "derive":
        return []
    listed = DERIVE_LIST.match(text, end)
    if listed is None:
        return ["the derive list was not found"]
    names = [name.strip() for name in listed.group(1).split(",") if name.strip()]
    return [
        f"the derive {name} is not permitted"
        for name in names
        if name not in DERIVE_NAMES
    ]


def token_scope_problems(relative, text):
    dialog = relative == UNSAFE_SCOPE_FILE
    scope = text.find(BRIDGE_SCOPE) if dialog and text.count(BRIDGE_SCOPE) == 1 else -1
    if dialog and scope < 0:
        yield 0, "the dialog must have one mod bridge"
    bridge = (0, 0)
    if scope >= 0:
        opening = scope + len(BRIDGE_SCOPE) - len("{\n")
        bridge = (opening, block_end(text, opening))
    objects = 0
    for token, index in rust_tokens(text):
        if token is None:
            continue
        end = index + len(token)
        if token.startswith(RAW_IDENTIFIER) or (
            text[max(0, index - len(RAW_IDENTIFIER)) : index] == RAW_IDENTIFIER
        ):
            yield index, "raw identifiers are not permitted"
        if token == "use":
            yield from use_problems(text, index)
        attribute = is_attribute(text, index)
        if attribute:
            rooted = attribute_root(text, index)[1]
            for message in attribute_problems(text, token, end, rooted):
                yield index, message
        if attribute and token in BRIDGE_ATTRIBUTES:
            if not bridge[0] <= index < bridge[1]:
                yield index, f"the attribute {token} is permitted only in mod bridge"
            if token == BRIDGE_OBJECT:
                objects += 1
                if objects > 1:
                    yield index, f"mod bridge may have only one {BRIDGE_OBJECT}"
        name = RUST_IDENTIFIER.match(text, skip_space(text, end))
        if token == "mod" and name and name.group(0) in crate_names():
            yield index, "a module may not have the name of a crate"
        if token in BANNED_TOKENS:
            yield index, BANNED_TOKENS[token]
        if token in DIALOG_PATHS:
            path = PATH_NAME.match(text, end)
            if not dialog:
                yield index, f"only {UNSAFE_SCOPE_FILE} may name {token}"
            elif path is None or path.group(1) not in DIALOG_PATHS[token]:
                yield (
                    index,
                    f"{token} may only be used as a path to a permitted name",
                )
        if MACRO_CALL.match(text, end):
            path = re.sub(r"\s+", "", text[path_start(text, index) : end])
            if "::" in path:
                if path not in MACRO_PATHS:
                    yield index, f"the macro {path} is not permitted"
            elif token not in PREFIX_KEYWORDS and token not in MACRO_NAMES:
                yield index, f"the macro {token} is not permitted"


def unsafe_scope_problems(relative, text):
    if CRATE_ROOT.fullmatch(relative) and not text.startswith(CRATE_ROOT_FORBID):
        yield 0, "a crate root must start with #![forbid(unsafe_code)]"
    if relative == LIBRARY_ROOT:
        yield from library_root_problems(text)
    yield from token_scope_problems(relative, text)
    if relative == UNSAFE_SCOPE_FILE:
        for match in DIALOG_MODULE_FILE.finditer(text):
            yield match.start(), "the dialog may not load other module files"
    for name in BRIDGE_INTERNALS:
        for match in re.finditer(rf"\b{name}\b", text):
            yield match.start(), f"{name} is not permitted"


def rust_problems(text, relative=""):
    if shebang_length(text):
        yield 0, "a Rust file may start with #! only for an inner attribute"
    control = RUST_CONTROL_CHARACTER.search(text)
    if control:
        yield control.start(), "a Rust file may not have control characters"
    for token, index in rust_tokens(text):
        if token is None:
            yield index, "comments are not permitted"
        elif token == "unsafe":
            yield index, "unsafe code is not permitted"
        elif token == "unsafe_code":
            if not text[:index].endswith(FORBID_UNSAFE):
                yield index, "unsafe_code may only be forbidden"
        elif token == "include":
            yield index, "the include macro is not permitted"
        elif token in ATTRIBUTE_PROBLEMS:
            before = text[:index].rstrip()
            if before.endswith("r#"):
                before = before[:-2].rstrip()
            after = text[index + len(token) :].lstrip()
            if before.endswith(("[", "(", ",")) and after.startswith("="):
                yield index, ATTRIBUTE_PROBLEMS[token]


ACTIVATION_SCRIPT = re.compile(
    r'const ACTIVATION_SCRIPT: &str = "((?:[^"\\]|\\.)*)";', re.DOTALL
)
SCRIPT_COMMENTS = ("//", "/*", "<!--", "-->")


def activation_script_problems(relative, text):
    if relative != "src/broker/kwin.rs":
        return
    match = ACTIVATION_SCRIPT.search(text)
    if match is None:
        yield 1, "the KWin activation script was not found"
        return
    script = match.group(1)
    escape = script.find("\\")
    if escape >= 0:
        yield line_of(text, match.start(1) + escape), "escapes are not permitted"
    for marker in SCRIPT_COMMENTS:
        position = script.find(marker)
        if position >= 0:
            yield line_of(text, match.start(1) + position), "comments are not permitted"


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


RST_FORBIDDEN_DIRECTIVE = re.compile(
    r"\.\.\s+(?:\|[^|]*\|\s+)?(include|meta|raw|unicode|role|default-role)\s*::",
    re.IGNORECASE,
)
RST_QUIET = {"report_level": 5, "halt_level": 5}


def unused_rst_definitions(path, text, tree):
    settings = get_default_settings(Parser)
    settings.report_level = RST_QUIET["report_level"]
    settings.halt_level = RST_QUIET["halt_level"]
    settings.file_insertion_enabled = False
    settings.raw_enabled = False
    document = new_document(str(path), settings)
    Parser().parse(text, document)
    used = {
        reference["refname"].lower()
        for reference in document.findall(nodes.substitution_reference)
    }
    for definition in document.findall(nodes.substitution_definition):
        for name in definition["names"]:
            if name.lower() not in used:
                yield definition.line or 0, f"the substitution {name} is not used"
    for target in tree.findall(nodes.target):
        if target["names"] and not getattr(target, "referenced", 0):
            name = target["names"][0]
            yield target.line or 0, f"the target {name} is not used"


def rst_problems(path, text):
    tree = publish_doctree(
        text,
        source_path=str(path),
        settings_overrides={
            **RST_QUIET,
            "file_insertion_enabled": False,
            "raw_enabled": False,
        },
    )
    for match in RST_FORBIDDEN_DIRECTIVE.finditer(text):
        yield (
            line_of(text, match.start()),
            f"the {match.group(1)} directive is not permitted",
        )
    yield from unused_rst_definitions(path, text, tree)
    for meta in tree.findall(lambda node: node.tagname == "meta"):
        yield meta.line or 0, "the meta directive is not permitted"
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
    data = path.read_bytes()
    if DATA_PATH.fullmatch(relative):
        if suffix.lower() not in DATA_SUFFIXES or data.startswith(b"#!"):
            problems.add(relative, 0, "source files are not permitted in data")
        return
    if relative == "LICENSE":
        if hashlib.sha256(data).hexdigest() != LICENSE_SHA256:
            problems.add(relative, 0, "LICENSE must be the text of the AGPL-3.0")
        return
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
    if relative == "Cargo.lock":
        if not text.startswith(CARGO_LOCK_HEADER):
            problems.add(relative, 1, "Cargo.lock must start with the Cargo header")
            return
        body = text[len(CARGO_LOCK_HEADER) :]
        header_lines = CARGO_LOCK_HEADER.count("\n")
        for index in toml_comments(body):
            problems.add(
                relative,
                header_lines + line_of(body, index),
                "comments are not permitted",
            )
    elif relative == ".gitignore":
        if text != GITIGNORE:
            problems.add(relative, 1, ".gitignore must have only /result and /target")
    elif suffix == ".rs":
        for index, message in rust_problems(text, relative):
            problems.add(relative, line_of(text, index), message)
        for index, message in unsafe_scope_problems(relative, text):
            problems.add(relative, line_of(text, index), message)
        for line, message in activation_script_problems(relative, text):
            problems.add(relative, line, message)
    elif suffix == ".rst":
        for line, message in rst_problems(path, text):
            problems.add(relative, line, message)
    elif suffix in COMMENT_SCANNERS:
        for line in COMMENT_SCANNERS[suffix](text):
            problems.add(relative, line, "comments are not permitted")
    else:
        problems.add(relative, 0, "the comment check does not know this file type")


def action_references(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "uses":
                yield item
            else:
                yield from action_references(item)
    elif isinstance(value, list):
        for item in value:
            yield from action_references(item)


def check_workflows(root, problems):
    for path in sorted((root / ".github" / "workflows").glob("*.yml")):
        relative = path.relative_to(root).as_posix()
        text = path.read_text()
        for token in yaml.scan(text, Loader=yaml.SafeLoader):
            if isinstance(token, (yaml.AliasToken, yaml.AnchorToken)):
                problems.add(
                    relative,
                    token.start_mark.line + 1,
                    "YAML anchors and aliases are not permitted",
                )
        for reference in action_references(yaml.safe_load(text)):
            if not isinstance(reference, str) or not (
                reference.startswith("./") or CHECKOUT_PIN.fullmatch(reference)
            ):
                problems.add(
                    relative, 0, f"the action {reference} needs a full commit pin"
                )


CARGO_CONFIG = """[registry]
global-min-publish-age = "2 days"

[resolver]
incompatible-publish-age = "deny"
"""


MANIFEST_KEYS = {
    "bench",
    "bin",
    "dependencies",
    "dev-dependencies",
    "features",
    "lib",
    "lints",
    "package",
    "profile",
    "test",
}
LIBRARY_KEYS = {"path"}
TARGET_KEYS = {"harness", "name", "path", "required-features"}
DEPENDENCIES = {
    "aes",
    "base64ct",
    "cbc",
    "chacha20poly1305",
    "clap",
    "clap_complete",
    "clap_complete_nushell",
    "cxx-qt-lib",
    "ed25519-dalek",
    "getrandom",
    "hkdf",
    "hmac",
    "linux-keyutils",
    "listenfd",
    "minicbor",
    "ml-dsa",
    "nix",
    "p256",
    "p384",
    "p521",
    "poly1305",
    "qtbridge",
    "rsa",
    "rustix",
    "sha2",
    "subtle",
    "zbus",
    "zeroize",
}
DEV_DEPENDENCIES = {"criterion"}
DEPENDENCY_KEYS = {"default-features", "features", "version"}
REGISTRY_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
ROOT_ONLY_FILES = {"Cargo.toml", "Cargo.lock"}


def dependency_problems(manifest, table, allowed):
    dependencies = manifest.get(table, {})
    if set(dependencies) != allowed:
        yield f"{table} must be exactly the reviewed list in nix/rules.py"
    for name, specification in dependencies.items():
        if (
            isinstance(specification, dict)
            and not set(specification) <= DEPENDENCY_KEYS
        ):
            yield f"the dependency {name} may set only a version and features"


def lock_problems(root, package_name):
    lock = tomllib.loads((root / "Cargo.lock").read_text())
    for package in lock.get("package", []):
        source = package.get("source")
        if package.get("name") == package_name and source is None:
            continue
        if source != REGISTRY_SOURCE:
            yield f"the package {package.get('name')} must come from crates.io"


def check_cargo(root, problems):
    manifest = tomllib.loads((root / "Cargo.toml").read_text())
    for key in sorted(set(manifest) - MANIFEST_KEYS):
        problems.add("Cargo.toml", 1, f"the table {key} is not permitted")
    if not set(manifest.get("lib", {})) <= LIBRARY_KEYS:
        problems.add("Cargo.toml", 1, "the library may set only its path")
    for kind in ("bin", "test", "bench"):
        for target in manifest.get(kind, []):
            if not set(target) <= TARGET_KEYS:
                problems.add(
                    "Cargo.toml", 1, f"a {kind} target sets a key that is not permitted"
                )
    for message in dependency_problems(manifest, "dependencies", DEPENDENCIES):
        problems.add("Cargo.toml", 1, message)
    for message in dependency_problems(manifest, "dev-dependencies", DEV_DEPENDENCIES):
        problems.add("Cargo.toml", 1, message)
    for message in lock_problems(root, manifest.get("package", {}).get("name")):
        problems.add("Cargo.lock", 1, message)
    if manifest.get("lints", {}).get("rust", {}).get("unsafe_code") != "deny":
        problems.add("Cargo.toml", 1, "lints.rust.unsafe_code must be deny")
    if manifest.get("package", {}).get("build") is not False:
        problems.add("Cargo.toml", 1, "package.build must be false")
    if manifest.get("workspace") is not None:
        problems.add("Cargo.toml", 1, "a workspace is not permitted")
    if manifest.get("lib", {}).get("path") != LIBRARY_ROOT:
        problems.add("Cargo.toml", 1, f"the library path must be {LIBRARY_ROOT}")
    binaries = manifest.get("bin", [])
    if [binary.get("path") for binary in binaries] != ["src/main.rs"]:
        problems.add("Cargo.toml", 1, "the only binary path must be src/main.rs")
    for kind in ("test", "bench", "example"):
        for target in manifest.get(kind, []):
            if "path" in target:
                problems.add("Cargo.toml", 1, f"a {kind} target may not set a path")
    targets = [manifest.get("lib", {})]
    for kind in ("bin", "test", "bench", "example"):
        targets.extend(manifest.get(kind, []))
    for target in targets:
        target_path = target.get("path")
        if target_path is not None and (
            not target_path.endswith(".rs") or DATA_PATH.fullmatch(target_path)
        ):
            problems.add("Cargo.toml", 1, "a target path must be Rust code")
    if (root / ".cargo" / "config.toml").read_text() != CARGO_CONFIG:
        problems.add(".cargo/config.toml", 1, "the Cargo configuration must not change")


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
        if path.name in ROOT_ONLY_FILES and relative != path.name:
            problems.add(relative, 0, "only the root directory may have Cargo files")
        check_file(path, relative, problems)
    check_cargo(root, problems)
    check_workflows(root, problems)
    for message in problems.messages:
        print(message)
    sys.exit(1 if problems.messages else 0)


if __name__ == "__main__":
    main()
