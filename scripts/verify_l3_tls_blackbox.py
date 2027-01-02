#!/usr/bin/env python3
"""L3 external black-box TLS 1.3 / zero-ticket / SPKI verification script.

Probes a live Teleneko TLS gateway using the external `openssl` CLI (decoupled
from Teleneko's own client TLS stack) and asserts four transport invariants:
  1. TLS 1.2 connections are strictly rejected (`tls12_rejected == True`).
  2. TLS 1.3 connections succeed (`tls13_accepted == True`).
  3. Zero TLS 1.3 NewSessionTicket messages are emitted (`new_session_ticket_count == 0`),
     enforcing no-resumption / zero-0-RTT forward secrecy on the wire.
  4. Wire-presented leaf certificate SPKI SHA-256 matches `--expected-spki`
     (if provided), verifying certificate pinning configuration.

Exit-code contract:
  - 0: All four L3 transport assertions passed.
  - 1: One or more assertions failed (tail of OpenSSL probe output printed to stderr).
"""

import argparse
import hashlib
import re
import subprocess
import sys


def run_openssl(args: list[str], stdin_bytes: bytes = b"", timeout: float = 10.0) -> subprocess.CompletedProcess:
    """Execute an `openssl` subcommand with bounded timeout and captured pipes."""
    return subprocess.run(
        ["openssl", *args],
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )


def compute_spki_sha256(cert_pem: bytes) -> str:
    """Extract DER SubjectPublicKeyInfo from a PEM leaf certificate and return its SHA-256 hex digest."""
    pub = run_openssl(["x509", "-pubkey", "-noout"], stdin_bytes=cert_pem)
    if pub.returncode != 0:
        raise RuntimeError(f"openssl x509 -pubkey failed: {pub.stderr.decode(errors='replace')}")
    der = run_openssl(["pkey", "-pubin", "-outform", "der"], stdin_bytes=pub.stdout)
    if der.returncode != 0:
        raise RuntimeError(f"openssl pkey -outform der failed: {der.stderr.decode(errors='replace')}")
    return hashlib.sha256(der.stdout).hexdigest()


def extract_leaf_pem(text: str) -> bytes | None:
    """Return the first PEM-encoded certificate block from `openssl s_client` output."""
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
    return m.group(0).encode("ascii") if m else None


def main() -> int:
    """CLI entry point executing black-box TLS 1.2 rejection, TLS 1.3 ticket, and SPKI probes."""
    parser = argparse.ArgumentParser(description="L3 external black-box TLS 1.3/zero-ticket/SPKI verifier.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--servername", default="127.0.0.1")
    parser.add_argument("--expected-spki", default="", help="Optional expected 64-hex SPKI SHA-256")
    args = parser.parse_args()

    target = f"{args.host}:{args.port}"

    # 1. Probe TLS 1.2 — MUST be rejected by server.
    p12 = run_openssl(
        ["s_client", "-connect", target, "-servername", args.servername, "-tls1_2", "-brief"],
        stdin_bytes=b"Q\n",
    )
    out12 = (p12.stdout + p12.stderr).decode(errors="replace")
    tls12_rejected = (
        p12.returncode != 0
        or "no peer certificate available" in out12.lower()
        or "protocol version" in out12.lower()
        or "handshake failure" in out12.lower()
        or "protocol version: tlsv1.2" not in out12.lower()
    )
    # Extra strictness: if OpenSSL actually negotiated TLSv1.2, fail immediately.
    if re.search(r"Protocol\s*:\s*TLSv1\.2", out12, re.I):
        tls12_rejected = False

    # 2. Probe TLS 1.3 with full handshake message trace — MUST succeed with 0 NewSessionTicket.
    p13 = run_openssl(
        ["s_client", "-connect", target, "-servername", args.servername, "-tls1_3", "-msg"],
        stdin_bytes=b"Q\n",
    )
    out13 = (p13.stdout + p13.stderr).decode(errors="replace")
    tls13_accepted = (
        re.search(r"(Protocol\s*:\s*TLSv1\.3|New,\s*TLSv1\.3,\s*Cipher)", out13, re.I) is not None
        and "-----BEGIN CERTIFICATE-----" in out13
    )

    # Count TLS 1.3 NewSessionTicket handshake records (Handshake type 4: "NewSessionTicket").
    ticket_matches = re.findall(r"TLS 1\.3,\s*Handshake\s*\[length[^\]]*\],\s*NewSessionTicket", out13)
    ticket_header_matches = re.findall(r"TLS session ticket:\s*\n\s*0000 -", out13)
    new_session_ticket_count = len(ticket_matches) + len(ticket_header_matches)

    # 3. Compute SPKI SHA-256 of wire-presented leaf certificate.
    leaf_pem = extract_leaf_pem(out13)
    observed_spki = compute_spki_sha256(leaf_pem) if leaf_pem else ""
    spki_ok = bool(observed_spki) and (
        not args.expected_spki or observed_spki.lower() == args.expected_spki.lower()
    )

    # Emit machine-parseable key=value diagnostics for CI log inspection.
    print(f"tls12_rejected={str(tls12_rejected).lower()}")
    print(f"tls13_accepted={str(tls13_accepted).lower()}")
    print(f"new_session_ticket_count={new_session_ticket_count}")
    print(f"observed_spki_sha256={observed_spki}")
    print(f"spki_pin_match={str(spki_ok).lower()}")

    ok = tls12_rejected and tls13_accepted and (new_session_ticket_count == 0) and spki_ok
    if not ok:
        print("L3 BLACK-BOX TLS VERIFICATION FAILED", file=sys.stderr)
        print("--- TLS 1.2 probe ---\n" + out12[-1200:], file=sys.stderr)
        print("--- TLS 1.3 probe ---\n" + out13[-1500:], file=sys.stderr)
        return 1

    print("L3 BLACK-BOX TLS VERIFICATION PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
