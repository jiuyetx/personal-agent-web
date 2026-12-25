"""Fail closed without displaying the matching values in public logs."""
from ipaddress import IPv4Address
from pathlib import Path
import re
import subprocess

PRIVATE = re.compile(
    r"(^|/)(\.env($|\.)|\.dev\.vars|\.ssh/|\.cloudflared/|\.wrangler/|credentials|"
    r"wrangler.*\.(toml|jsonc?)$|id_(rsa|ed25519)|[^/]+\.(pem|key|pfx|p12|dump|sqlite|log|jsonl)$|"
    r"(deploy|private|dist|node_modules|test-results|playwright-report)/|[^/]*(deploy|runbook)[^/]*\.md$)", re.I)
CREDENTIAL = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|(?:github_pat_|gh[pousr]_|sk-)[\w-]{24,}|"
    r"(?<!\w)AKIA[A-Z0-9]{16}\b|(?:postgres(?:ql)?|https?)://[^/\s:@]+:[^/\s@]+@|"
    r"/[U]sers/[^/\s]+/|[\w.-]+@(?:\d{1,3}\.){3}\d{1,3}\b")
ADDRESS = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def sensitive(line):
    if CREDENTIAL.search(line):
        return True
    # SVG path coordinates can contain four adjacent decimal components.
    line = re.sub(r'<path d="[A-Za-z0-9 ,.+-]+"', '', line)
    for value in ADDRESS.findall(line):
        try:
            addr = IPv4Address(value)
        except ValueError:
            continue
        if not (addr.is_loopback or addr.is_unspecified or addr.is_multicast):
            return True
    return False


def check():
    names = subprocess.check_output(["git", "ls-files", "-z"]).decode().split("\0")
    bad = 0
    for index, name in enumerate(names[:-1]):
        path = Path(name)
        if path.is_symlink() or not path.is_file() or PRIVATE.search(name):
            print("Blocked file at index", index)
            bad += 1
            continue
        with path.open(encoding="utf8", errors="strict") as src:
            for number, line in enumerate(src, 1):
                if sensitive(line):
                    print("Check tracked file", index, "line", number)
                    bad += 1
                    break
    if bad:
        raise SystemExit("Remove private files or values before publishing (indices use git ls-files -z, zero based).")
    print("Public file check passed")


if __name__ == "__main__":
    check()
