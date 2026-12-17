#!/usr/bin/env python3
"""End-to-end unit + Python cryptography cross-verification suite for crypto/ (AES-256-GCM + HKDF-SHA256)."""

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(token: str) -> bytes:
    pad = "=" * ((4 - len(token) % 4) % 4)
    return base64.urlsafe_b64decode(token + pad)


def assert_clean_sanitizer(stderr: str):
    for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
        assert tok not in stderr, f"sanitizer token in stderr: {stderr}"


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/test_crypto"
    label = sys.argv[2] if len(sys.argv) > 2 else "Release"
    print(f"=== Running Crypto AEAD/HKDF Suite [{label}] ({binary}) ===")

    tmp = tempfile.mkdtemp(prefix="honk_crypto_")
    in_path = os.path.join(tmp, "in.json")
    out_path = os.path.join(tmp, "out.json")
    try:
        key = os.urandom(32)
        aad = b"honk-aead-aad-v1:\x00\xff"
        py_msg_pt = b"Python -> Goose AES-256-GCM cross-verification payload!\x00\x01\x02"
        py_big_pt = os.urandom(100 * 1024)

        aes = AESGCM(key)
        n_empty = os.urandom(12)
        n_msg = os.urandom(12)
        n_big = os.urandom(12)

        py_empty = n_empty + aes.encrypt(n_empty, b"", b"")
        py_msg = n_msg + aes.encrypt(n_msg, py_msg_pt, aad)
        py_big = n_big + aes.encrypt(n_big, py_big_pt, aad)

        # Tamper last byte (tag)
        py_tampered = bytearray(py_msg)
        py_tampered[-1] ^= 0x55

        # HKDF cross-verification
        hkdf_ikm = os.urandom(47)
        hkdf_salt = os.urandom(19)
        hkdf_info = b"honk-session-key-derivation-v1"
        hkdf_len = 97
        hkdf_okm = HKDF(
            algorithm=hashes.SHA256(),
            length=hkdf_len,
            salt=hkdf_salt,
            info=hkdf_info,
        ).derive(hkdf_ikm)

        gs_pt = b"Goose -> Python AES-256-GCM cross-verification payload!\xff\xfe\x00"
        gs_big_pt = os.urandom(100 * 1024)

        fixtures = {
            "key_hex": key.hex(),
            "aad_hex": aad.hex(),
            "py_empty_hex": py_empty.hex(),
            "py_msg_hex": py_msg.hex(),
            "py_msg_pt_hex": py_msg_pt.hex(),
            "py_tampered_hex": bytes(py_tampered).hex(),
            "py_big_hex": py_big.hex(),
            "py_big_pt_hex": py_big_pt.hex(),
            "py_msg_b64url": b64url_encode(py_msg),
            "hkdf_ikm_hex": hkdf_ikm.hex(),
            "hkdf_salt_hex": hkdf_salt.hex(),
            "hkdf_info_hex": hkdf_info.hex(),
            "hkdf_len": hkdf_len,
            "hkdf_okm_hex": hkdf_okm.hex(),
            "gs_pt_hex": gs_pt.hex(),
            "gs_big_pt_hex": gs_big_pt.hex(),
        }
        with open(in_path, "w") as f:
            json.dump(fixtures, f)

        proc = subprocess.run(
            [binary, "cross", in_path, out_path],
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode != 0:
            print(proc.stdout)
            print(proc.stderr, file=sys.stderr)
            raise AssertionError(f"{binary} failed with exit code {proc.returncode}")
        assert_clean_sanitizer(proc.stderr)
        for line in proc.stdout.strip().splitlines():
            print(f"  {line}")

        with open(out_path) as f:
            out_data = json.load(f)

        # Decrypt Goose-sealed blobs with Python cryptography AESGCM
        gs_sealed = bytes.fromhex(out_data["gs_sealed_hex"])
        assert len(gs_sealed) == 12 + len(gs_pt) + 16
        assert aes.decrypt(gs_sealed[:12], gs_sealed[12:], aad) == gs_pt

        gs_empty = bytes.fromhex(out_data["gs_empty_hex"])
        assert len(gs_empty) == 28
        assert aes.decrypt(gs_empty[:12], gs_empty[12:], b"") == b""

        gs_big = bytes.fromhex(out_data["gs_big_hex"])
        assert len(gs_big) == 12 + len(gs_big_pt) + 16
        assert aes.decrypt(gs_big[:12], gs_big[12:], aad) == gs_big_pt

        gs_b64 = b64url_decode(out_data["gs_b64url"])
        assert aes.decrypt(gs_b64[:12], gs_b64[12:], aad) == gs_pt

        # Verify Python rejects tampered Goose ciphertext too
        bad = bytearray(gs_sealed)
        bad[14] ^= 0x01
        try:
            aes.decrypt(bytes(bad[:12]), bytes(bad[12:]), aad)
            raise AssertionError("expected InvalidTag")
        except InvalidTag:
            pass

        print("  Python AESGCM decrypted & verified all Goose-sealed outputs")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"=== Crypto AEAD/HKDF Suite PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
