# Local fixtures only. compare.mjs supplies ten unmodified, hash-pinned upstream
# functions. It never sources the upstream file or calls its entry point.
set -u
do_json=false
do_pretty_json=false
case "$1" in
    flat) do_json=true ;;
    pretty) do_pretty_json=true ;;
    *) exit 2 ;;
esac
JSONFILE="$2"
shift 2
ERRFILE=/dev/stderr
do_mass_testing=false
do_mx_all_ips=false
GIVE_HINTS=true
FIRST_FINDING=true
SEVERITY_LEVEL=0
LOW=2
SERVER_COUNTER=0
NODEIP=192.0.2.27
PORT=443
rDNS=""
PROG_NAME=testssl.sh
CMDLINE="(offline fixture)"
HNAME=local
OPENSSL_LOCATION=openssl
VERSION=3.2.5
GIT_REL_SHORT=4f17be93
OSSL_NAME=OpenSSL
OSSL_VER=fixture
OSSL_BUILD_DATE="test harness"
# Deterministic envelope data, NOT the stopwatch. A zero in testssl.sh means
# "Scan interrupted". Wall time is measured in the parent, independent of JSON.
START_TIME=1797949800
SCAN_TIME=1
NODE=api.example.test

if "$do_json"; then
    printf '[\n' > "$JSONFILE" || exit 5
else
    printf '{\n' > "$JSONFILE" || exit 5
    fileout_pretty_json_banner >> "$JSONFILE"
fi

emit() {
    fileout_json_finding "$1" INFO "$2" "" "" ""
    FIRST_FINDING=false
}

for input in "$@"; do
    if [[ $# -gt 1 ]]; then NODE="${input##*/}"; fi
    SERVER_COUNTER=$((SERVER_COUNTER + 1))
    pem="$(<"$input")" || exit 4
    serial="$(determine_cert_fingerprint_serial "$pem" "-serial")"
    sha1="$(determine_cert_fingerprint_serial "$pem" "-fingerprint -sha1")"
    sha256="$(determine_cert_fingerprint_serial "$pem" "-fingerprint -sha256")"
    [[ -n "$serial" && ${#sha1} -eq 40 && ${#sha256} -eq 64 ]] || exit 4
    emit service file
    if "$do_pretty_json"; then
        fileout_section_header 0 false
        fileout_section_footer false
        fileout_section_header 2 false
        for section in 3 4 5 6 7; do fileout_section_header "$section" true; done
    fi
    emit cert_serialNumber "$serial"
    emit cert_fingerprintSHA1 "$sha1"
    emit cert_fingerprintSHA256 "$sha256"
    if "$do_pretty_json"; then
        for section in 8 9 10 11 12; do fileout_section_header "$section" true; done
        fileout_section_footer true
    fi
done
fileout_json_footer
