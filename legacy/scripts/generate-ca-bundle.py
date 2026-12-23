#!/usr/bin/env python3
"""Generate ca_bundle.h (PEM + DER array) from system Mozilla Root CAs at build time.
Avoids committing any .pem files into git (enforced by scripts/audit-source.sh).
"""
import base64
import pathlib
import re
import sys

def main() -> int:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} <ca-certificates.crt> <out/ca_bundle.h>", file=sys.stderr)
        return 2

    src = pathlib.Path(sys.argv[1])
    dst = pathlib.Path(sys.argv[2])
    raw = src.read_text(encoding="ascii", errors="ignore")

    blocks = re.findall(
        r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----",
        raw,
    )
    if not blocks:
        print(f"ERROR: No certificates found in {src}", file=sys.stderr)
        return 1

    der_certs: list[bytes] = []
    pem_lines: list[str] = []
    for b64 in blocks:
        clean_b64 = re.sub(r"\s+", "", b64)
        der = base64.b64decode(clean_b64)
        der_certs.append(der)
        pem_lines.append("-----BEGIN CERTIFICATE-----")
        for i in range(0, len(clean_b64), 64):
            pem_lines.append(clean_b64[i : i + 64])
        pem_lines.append("-----END CERTIFICATE-----")

    pem_blob = ("\n".join(pem_lines) + "\n").encode("ascii")

    dst.parent.mkdir(parents=True, exist_ok=True)
    with dst.open("w", encoding="utf-8") as fh:
        fh.write("/* Auto-generated at build time from system Mozilla Root CAs. Do not commit. */\n")
        fh.write("#ifndef COREVETO_CA_BUNDLE_H\n#define COREVETO_CA_BUNDLE_H\n\n")
        fh.write("#include <stddef.h>\n\n")
        fh.write("static const unsigned char COREVETO_CA_BUNDLE_PEM[] = {\n")
        for i in range(0, len(pem_blob), 16):
            chunk = pem_blob[i : i + 16]
            fh.write("  " + ", ".join(f"0x{b:02x}" for b in chunk) + ",\n")
        fh.write("  0x00\n};\n")
        fh.write(f"static const size_t COREVETO_CA_BUNDLE_PEM_LEN = sizeof(COREVETO_CA_BUNDLE_PEM);\n\n")

        for idx, der in enumerate(der_certs):
            fh.write(f"static const unsigned char COREVETO_CA_DER_{idx}[] = {{\n")
            for i in range(0, len(der), 16):
                chunk = der[i : i + 16]
                fh.write("  " + ", ".join(f"0x{b:02x}" for b in chunk) + ",\n")
            fh.write("};\n")

        fh.write("\ntypedef struct cv_der_cert_entry {\n")
        fh.write("  const unsigned char *data;\n")
        fh.write("  size_t len;\n")
        fh.write("} cv_der_cert_entry_t;\n\n")
        fh.write("static const cv_der_cert_entry_t COREVETO_CA_DER_CERTS[] = {\n")
        for idx, der in enumerate(der_certs):
            fh.write(f"  {{ COREVETO_CA_DER_{idx}, {len(der)} }},\n")
        fh.write("};\n")
        fh.write(f"static const size_t COREVETO_CA_DER_COUNT = {len(der_certs)};\n\n")
        fh.write("#endif /* COREVETO_CA_BUNDLE_H */\n")

    print(f"Generated {dst} with {len(der_certs)} Root CA certificates ({len(pem_blob)} PEM bytes).")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
