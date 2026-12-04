import json
import pathlib
import sys


def compatible_version(version):
    major, minor, patch = version.lstrip("v").split("+")[0].split("-")[0].split(".", 2)
    if major != "0":
        return major
    if minor != "0":
        return f"0.{minor}"
    return f"0.0.{patch}"


def main():
    tree = pathlib.Path(sys.argv[1]).read_text()
    exceptions = json.loads(sys.argv[2])
    found = {}
    for line in tree.splitlines():
        fields = [
            field
            for field in line.replace("(proc-macro)", "").split()
            if field != "(*)"
        ]
        if len(fields) >= 2 and fields[1].startswith("v"):
            version = compatible_version(fields[1])
            source = " ".join(fields[2:])
            found.setdefault(fields[0], set()).add(
                f"{version} {source}" if source else version
            )
    found = {name: versions for name, versions in found.items() if len(versions) > 1}
    expected = {
        name: set(exception["versions"]) for name, exception in exceptions.items()
    }
    for name, exception in exceptions.items():
        chain = exception.get("chain")
        if not isinstance(chain, str) or not chain.strip():
            print(f"{name}: the exception must give the dependency chain")
            sys.exit(1)
    if found == expected:
        return
    for name in sorted(found.keys() | expected.keys()):
        if found.get(name) != expected.get(name):
            print(
                f"{name}: found {sorted(found.get(name, []))}, "
                f"exception {sorted(expected.get(name, []))}"
            )
    print("The duplicate dependencies are not the same as the exceptions in flake.nix.")
    print(tree)
    sys.exit(1)


if __name__ == "__main__":
    main()
