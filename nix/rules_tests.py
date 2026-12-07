import importlib.util
import pathlib
import sys
import tempfile

COMMENT = "comments are not permitted"

CASES = [
    ("src/a.rs", "fn main() {}\n// c\n", [(2, COMMENT)]),
    ("src/a.rs", "fn f() {}\n/* c */\n", [(2, COMMENT)]),
    ("src/a.rs", 'fn f() { let comment = "// text"; }\n', []),
    ("src/a.rs", "fn f<'a>(x: &'a str) -> char { let y = '/'; '\"' }\n", []),
    ("src/a.rs", 'const S: &str = r#"/* x */"#;\n', []),
    ("src/a.rs", "fn f() -> u8 { 1/2 }\n", []),
    (
        "src/a.rs",
        "fn f() { let r#type = 1; }\n",
        [(1, "raw identifiers are not permitted")],
    ),
    ("src/a.rs", "fn f() { unsafe {} }\n", [(1, "unsafe code is not permitted")]),
    (
        "src/a.rs",
        "#![allow(unsafe_code)]\n",
        [
            (1, "unsafe_code may only be forbidden"),
            (1, "the attribute allow is not permitted"),
        ],
    ),
    (
        "src/a.rs",
        "#!/bin/sh\nfn main() {}\n",
        [(1, "a Rust file may start with #! only for an inner attribute")],
    ),
    (
        "src/a.rs",
        "fn f() {}\x07\n",
        [(1, "a Rust file may not have control characters")],
    ),
    (
        "src/a.rs",
        'const X: &str = include!("x");\n',
        [
            (1, "the include macro is not permitted"),
            (1, "the macro include is not permitted"),
        ],
    ),
    (
        "src/lib.rs",
        "pub(crate) mod a;\n",
        [(1, "src/lib.rs may have only module declarations")],
    ),
    (
        "src/lib.rs",
        "pub mod a;\n",
        [(1, "each module except dialog must forbid unsafe_code")],
    ),
    ("src/lib.rs", "#[forbid(unsafe_code)]\npub mod a;\n", []),
    ("nix/a.nix", '{ a = "a#b"; }\n# c\n', [(2, COMMENT)]),
    ("nix/a.nix", '{ a = "#"; }\n', [(1, COMMENT)]),
    ("nix/a.nix", "{ a = ''\n  echo hi # c\n''; }\n", [(2, COMMENT)]),
    ("nix/a.nix", "{ a = ''\n  echo '#' \"#\"\n''; }\n", []),
    ("nix/a.toml", 'a = "#"\n# c\nb = """\n# x\n"""\n', [(2, COMMENT)]),
    (".github/workflows/a.yml", "on: push\n# c\n", [(2, COMMENT)]),
    (
        ".github/workflows/a.yml",
        "on: push\njobs:\n  a:\n    steps:\n      - run: |\n          echo hi # c\n",
        [(5, COMMENT)],
    ),
    ("nix/a.sh", "python3 -c 'x = 1  # c'\n", [(1, COMMENT)]),
    ("nix/a.sh", "python3 <<< 'x = 1  # c'\n", [(1, COMMENT)]),
    ("nix/a.sh", "python3 <<EOF\nx = 1  # c\nEOF\n", [(2, COMMENT)]),
    ("nix/a.sh", "bash -ec 'true # c'\n", [(1, COMMENT)]),
    ("nix/a.sh", "python3 \\\n  -c 'x = 1  # c'\n", [(2, COMMENT)]),
    ("nix/a.sh", "sed -e 's/a/b/' -e '# c'\n", [(1, COMMENT)]),
    ("nix/a.sh", "echo $'a\\'b' # c\n", [(1, COMMENT)]),
    ("nix/a.sh", "echo \"#\" '#' a#b\n", []),
    ("nix/a.py", 'x = "#"\n# c\n', [(2, COMMENT)]),
    ("nix/a.py", 'x = """\n# text\n"""\n', []),
    (
        "README.rst",
        "Title\n=====\n\n.. role:: custom\n",
        [(4, "the role directive is not permitted")],
    ),
    (
        "README.rst",
        "Title\n=====\n\n.. code-block:: shell\n\n   echo hi # c\n",
        [(6, COMMENT)],
    ),
    ("README.rst", "Title\n=====\n\n.. code-block:: text\n\n   # text\n", []),
]


def load_rules(path):
    specification = importlib.util.spec_from_file_location("rules", path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


def main():
    rules = load_rules(sys.argv[1])
    failures = []
    with tempfile.TemporaryDirectory() as directory:
        for relative, text, expected in CASES:
            path = pathlib.Path(directory) / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            problems = rules.Problems()
            rules.check_file(path, relative, problems)
            path.unlink()
            wanted = [f"{relative}:{line}: {message}" for line, message in expected]
            if problems.messages != wanted:
                failures.append(f"{relative} {text!r}: {problems.messages} != {wanted}")
    for failure in failures:
        print(failure)
    print(f"{len(CASES) - len(failures)} of {len(CASES)} rule cases passed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
