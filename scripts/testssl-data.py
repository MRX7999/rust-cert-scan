#!/usr/bin/env python3
"""Собирает crates/parity/data из каталога etc/ дистрибутива testssl.sh.

Запуск: python3 scripts/testssl-data.py <путь к testssl.sh> [--check]
С ключом --check файлы не переписываются: скрипт сравнивает их с тем, что
получилось бы сейчас, и завершается с кодом 1 при расхождении.
"""
import base64
import hashlib
import pathlib
import re
import subprocess
import sys

STORES = ["Apple", "Java", "Linux", "Microsoft", "Mozilla"]
CLIENT_FIELDS = (
    "names short ch_sni handshakebytes protos tlsvers lowest_protocol highest_protocol "
    "service minDhBits maxDhBits minRsaBits maxRsaBits minEcdsaBits curves requiresSha2 current"
).split()


def bash(script: str) -> str:
    return subprocess.run(["bash", "-c", script], check=True, capture_output=True, text=True).stdout


# Списки шифров из самого testssl.sh: имя у нас, функция и переменная.
FUNCTION_LISTS = [
    ("CERT_RSA_SIGN", "get_server_certificate", "a_rsa"),
    ("CERT_RSA_KEY", "get_server_certificate", "e_rsa"),
    ("CERT_DSS", "get_server_certificate", "a_dss"),
    ("CERT_DH", "get_server_certificate", "a_dh"),
    ("CERT_ECDH", "get_server_certificate", "a_ecdh"),
    ("CERT_ECDSA", "get_server_certificate", "a_ecdsa"),
    ("CERT_GOST", "get_server_certificate", "a_gost"),
    ("EXTENSIONS_CBC", "determine_tls_extensions", "cbc_cipher_list_hex"),
    ("SWEET32", "run_sweet32", "sweet32_ciphers_hex"),
    ("POODLE", "run_ssl_poodle", "cbc_ciphers_hex"),
    ("LOGJAM_DH", "run_logjam", "all_dh_ciphers"),
    ("LUCKY13_1", "run_lucky13", "cbc_ciphers_hex1"),
    ("LUCKY13_2", "run_lucky13", "cbc_ciphers_hex2"),
    ("WINSHOCK_ARIA", "run_winshock", "aria_ciphers"),
    ("WINSHOCK_CAMELLIA", "run_winshock", "camellia_ciphers"),
    ("WINSHOCK_CHACHA_CCM", "run_winshock", "chacha_ccm_ciphers"),
]


def function_lists(etc: pathlib.Path) -> str:
    text = (etc.parent / "testssl.sh").read_text()
    rows = ""
    for name, function, variable in FUNCTION_LISTS:
        body = re.search(rf"^{function}\(\) ?\{{$(.*?)^\}}", text, re.M | re.S).group(1)
        value = re.search(rf"^ *local (?:-r )?{variable}=[\"']([^\"']+)[\"']", body, re.M).group(1)
        rows += f"{name} " + " ".join(re.findall(r"[0-9a-f]{4}", re.sub(r"[, ]", "", value).lower())) + "\n"
    return rows


def ciphers(etc: pathlib.Path) -> str:
    rows = ["# hex\topenssl\trfc\tproto\tkx\tau\tenc\tmac\texport"]
    for line in (etc / "cipher-mapping.txt").read_text().splitlines():
        part = line.split()
        if len(part) < 9 or part[1] != "-":
            continue
        code = "".join(byte[2:].lower() for byte in part[0].split(","))
        values = [cell.split("=", 1)[1] for cell in part[5:9]]
        rows.append("\t".join([code, part[2], part[3], part[4], *values, "export" if "export" in part[9:] else ""]))
    return "\n".join(rows) + "\n"


def lists(etc: pathlib.Path) -> str:
    names = "TLS13_CIPHER TLS12_CIPHER TLS12_CIPHER_2ND_TRY TLS12_CIPHER_3RD_TRY TLS_CIPHER"
    out = bash(f'. "{etc}/tls_data.txt"; for n in {names}; do echo "$n" ${{!n}}; done')
    rows = "".join(
        line.split()[0] + " " + " ".join(re.findall(r"[0-9a-f]{4}", "".join(line.split()[1:]).replace(",", "").lower())) + "\n"
        for line in out.splitlines()
    )
    # Набор по умолчанию у OpenSSL из поставки testssl.sh: с ним она открывает
    # соединения, в которых порядок наборов выбирает сервер.
    default = bash(f'OPENSSL_CONF=/dev/null "{etc.parent}/bin/openssl.Linux.x86_64" ciphers -V DEFAULT')
    codes = re.findall(r"^\s*0x([0-9A-F]{2}),0x([0-9A-F]{2}) ", default, re.M)
    return rows + "OPENSSL_DEFAULT " + " ".join((a + b).lower() for a, b in codes) + "\n"


def key_shares(etc: pathlib.Path) -> str:
    out = bash(
        f'. "{etc}/tls_data.txt"; for i in "${{!TLS13_PUBLIC_KEY_SHARES[@]}}"; do '
        'v="${TLS13_PUBLIC_KEY_SHARES[i]}"; [ ${#v} -gt 4 ] && printf "%04x %s\\n" "$i" "$(tr -d " ,\\n" <<<"$v")"; done; true'
    )
    # Запись начинается с группы и длины ключа (4 байта), храним только сам ключ.
    return "".join(f"{line.split()[0]} {line.split()[1].lower()[8:]}\n" for line in out.splitlines())


def clients(etc: pathlib.Path) -> str:
    joined = "; ".join(f'printf "%s\\t" "${{{name}[i]}}"' for name in CLIENT_FIELDS)
    out = bash(f'SNI="SNI"; . "{etc}/client-simulation.txt"; for i in "${{!names[@]}}"; do {joined}; echo; done')
    return "# " + "\t".join(CLIENT_FIELDS) + "\n" + "".join(line.rstrip("\t") + "\n" for line in out.splitlines())


def primes(etc: pathlib.Path) -> str:
    rows, name = [], ""
    for line in (etc / "common-primes.txt").read_text().splitlines():
        if line.startswith("#"):
            name = line.lstrip("# ").strip()
        elif re.fullmatch(r"[0-9A-Fa-f]{64,}", line.strip()):
            rows.append(f"{line.strip().upper()}\t{name}")
    return "\n".join(rows) + "\n"


def curves(etc: pathlib.Path) -> str:
    rows = []
    for line in (etc / "curves-mapping.txt").read_text().splitlines():
        part = line.split()
        if len(part) >= 4:
            rows.append("".join(byte[2:] for byte in part[0].split(",")) + f"\t{part[2]}\t{part[3]}")
    return "\n".join(rows) + "\n"


def stores(etc: pathlib.Path) -> str:
    seen: dict[str, tuple[int, str]] = {}
    for index, store in enumerate(STORES):
        text = (etc / f"{store}.pem").read_text(errors="replace")
        for body in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.S):
            der = base64.b64decode("".join(body.split()))
            key = hashlib.sha256(der).hexdigest()
            mask, encoded = seen.get(key, (0, base64.b64encode(der).decode()))
            seen[key] = (mask | 1 << index, encoded)
    head = "# mask base64(DER); биты маски: " + ", ".join(f"{1 << i}={s}" for i, s in enumerate(STORES)) + "\n"
    return head + "".join(f"{mask:x} {body}\n" for _, (mask, body) in sorted(seen.items()))


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent / "crates" / "parity" / "data"
    source = pathlib.Path(sys.argv[1]).resolve()
    etc = source / "etc"
    files = {
        "ciphers.tsv": ciphers(etc),
        "cipher-lists.txt": lists(etc) + function_lists(etc),
        "key-shares.txt": key_shares(etc),
        "clients.tsv": clients(etc),
        "common-primes.tsv": primes(etc),
        "curves.tsv": curves(etc),
        "ca-stores.txt": stores(etc),
        "ca-hashes.txt": (etc / "ca_hashes.txt").read_text(),
    }
    stale = [name for name, text in files.items() if not (root / name).exists() or (root / name).read_text() != text]
    if "--check" in sys.argv:
        print("устарели: " + ", ".join(stale) if stale else "данные актуальны")
        return int(bool(stale))
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (root / name).write_text(text)
        print(f"{name}: {len(text)} байт, строк {text.count(chr(10))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
