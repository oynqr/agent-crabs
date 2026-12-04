import json
import pathlib
import sys


def compatible_version(version):
    major, minor, _ = version.lstrip("v").split("+")[0].split("-")[0].split(".", 2)
    return major if major != "0" else f"0.{minor}"


def main():
    tree = pathlib.Path(sys.argv[1]).read_text()
    exceptions = json.loads(sys.argv[2])
    found = {}
    for line in tree.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[1].startswith("v"):
            found.setdefault(fields[0], set()).add(compatible_version(fields[1]))
    found = {name: versions for name, versions in found.items() if len(versions) > 1}
    expected = {
        name: set(exception["versions"]) for name, exception in exceptions.items()
    }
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
