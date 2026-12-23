#!/usr/bin/env python3
"""Extract finding IDs emitted by testssl.sh (P5-01).

Usage: extract_testssl_ids.py PATH/TO/testssl.sh > ids.tsv

Output columns: function, id, kind, severities. kind is "static" for literal
IDs and "pattern" for IDs that still contain a shell variable after
substituting values assigned to jsonID-like variables in the same function.
severities is a comma-separated sorted set of literal severity arguments;
"dynamic" stands for a severity taken from a shell variable.
"""

import re
import sys

FDEF = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)[(][)]\s*[{]?\s*$")
ASSIGN = re.compile(r"\b(json[A-Za-z_]*|id[A-Za-z_]*)=\"([^\"$]*)\"")
CALL = re.compile(
    r"\bfileout(?:_insert_warning)?\s+\"([^\"]+)\"(?:\s+(\"[^\"]*\"|[^\s\"]+))?"
)
SEVERITIES = {"DEBUG", "INFO", "OK", "LOW", "MEDIUM", "HIGH", "CRITICAL", "WARN"}


def severity_of(raw: str | None) -> str:
    if not raw:
        return "none"
    value = raw.strip('"')
    if value in SEVERITIES:
        return value
    return "dynamic" if "$" in value else "other:" + value


def main() -> None:
    fn = ""
    env: dict[str, str] = {}
    seen: dict[tuple[str, str], str] = {}
    sev: dict[tuple[str, str], set[str]] = {}
    _, path = sys.argv
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            m = FDEF.match(line)
            if m:
                fn, env = m.group(1), {}
                continue
            if line.lstrip().startswith("#"):
                continue
            for a in ASSIGN.finditer(line):
                env[a.group(1)] = a.group(2)
            for c in CALL.finditer(line):
                ident = c.group(1)
                for k, v in env.items():
                    ident = ident.replace("${" + k + "}", v).replace("$" + k, v)
                kind = "pattern" if "$" in ident else "static"
                seen.setdefault((fn, ident), kind)
                sev.setdefault((fn, ident), set()).add(severity_of(c.group(2)))
    for key, kind in seen.items():
        fn_name, ident = key
        print(f"{fn_name}\t{ident}\t{kind}\t{','.join(sorted(sev.get(key, set())))}")


if __name__ == "__main__":
    main()
