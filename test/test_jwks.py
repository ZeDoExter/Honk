#!/usr/bin/env python3
"""End-to-end test suite for jwks/ (RS256, ES256, EdDSA JWTs, JWKS cache & rotation, HTTP guards)."""

import base64
import hashlib
import hmac
import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def int_to_b64url(n: int, min_len: int = 0) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    if min_len and len(raw) < min_len:
        raw = b"\x00" * (min_len - len(raw)) + raw
    return b64url(raw)


def sign_jwt(header: dict, payload: dict, priv_key, alg: str) -> str:
    h_b64 = b64url(json.dumps(header, separators=(",", ":")).encode())
    p_b64 = b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")

    if alg == "RS256":
        sig = priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "ES256":
        der = priv_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    elif alg == "EdDSA":
        sig = priv_key.sign(signing_input)
    elif alg == "HS256":
        sig = hmac.new(priv_key, signing_input, hashlib.sha256).digest()
    elif alg == "none":
        sig = b""
    else:
        raise ValueError(f"unsupported alg {alg}")

    return f"{h_b64}.{p_b64}.{b64url(sig)}"


def find_es256_edge_tokens(ec_priv, base_hdr, base_payload):
    """Find real ES256 signatures whose r||s exercises both high-bit padding (>=0x80)
    and leading-zero stripping (byte 0 == 0x00) during r||s -> ASN.1 DER conversion."""
    highbit_tok = None
    leadzero_tok = None
    for i in range(2000):
        p = dict(base_payload)
        p["jti"] = f"edge-{i}"
        tok = sign_jwt(base_hdr, p, ec_priv, "ES256")
        sig_b64 = tok.split(".")[2]
        pad = "=" * ((4 - len(sig_b64) % 4) % 4)
        raw = base64.urlsafe_b64decode(sig_b64 + pad)
        r0, s0 = raw[0], raw[32]
        if highbit_tok is None and (r0 >= 0x80 or s0 >= 0x80):
            highbit_tok = tok
        if leadzero_tok is None and (r0 == 0 or s0 == 0):
            leadzero_tok = tok
        if highbit_tok is not None and leadzero_tok is not None:
            return highbit_tok, leadzero_tok
    raise RuntimeError("failed to find ES256 high-bit and leading-zero signatures")


def build_fixtures():
    now = int(time.time())

    rsa1_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa2_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_priv = ec.generate_private_key(ec.SECP256R1())
    ed_priv = ed25519.Ed25519PrivateKey.generate()

    rsa1_pub = rsa1_priv.public_key()
    rsa2_pub = rsa2_priv.public_key()
    ec_pub = ec_priv.public_key()
    ed_pub = ed_priv.public_key()

    rsa1_nums = rsa1_pub.public_numbers()
    rsa2_nums = rsa2_pub.public_numbers()
    ec_nums = ec_pub.public_numbers()
    ed_raw = ed_pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    rsa_pem = rsa1_pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    ec_pem = ec_pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    ed_pem = ed_pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

    jwk_rsa1 = {
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa-1",
        "n": int_to_b64url(rsa1_nums.n), "e": int_to_b64url(rsa1_nums.e),
    }
    jwk_rsa2 = {
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa-2",
        "n": int_to_b64url(rsa2_nums.n), "e": int_to_b64url(rsa2_nums.e),
    }
    jwk_ec1 = {
        "kty": "EC", "use": "sig", "alg": "ES256", "kid": "ec-1", "crv": "P-256",
        "x": int_to_b64url(ec_nums.x, 32), "y": int_to_b64url(ec_nums.y, 32),
    }
    jwk_ed1 = {
        "kty": "OKP", "use": "sig", "alg": "EdDSA", "kid": "ed-1", "crv": "Ed25519",
        "x": b64url(ed_raw),
    }
    jwk_oct_ignored = {"kty": "oct", "use": "sig", "alg": "HS256", "kid": "oct-1", "k": b64url(b"secret")}
    jwk_enc_ignored = {
        "kty": "RSA", "use": "enc", "kid": "enc-1",
        "n": int_to_b64url(rsa1_nums.n), "e": int_to_b64url(rsa1_nums.e),
    }

    jwks_v1 = json.dumps({"keys": [jwk_oct_ignored, jwk_rsa1, jwk_enc_ignored, jwk_ec1, jwk_ed1]})
    jwks_v2 = json.dumps({"keys": [jwk_rsa2, jwk_ec1]})
    jwks_nokid = json.dumps({"keys": [{
        "kty": "RSA", "n": int_to_b64url(rsa1_nums.n), "e": int_to_b64url(rsa1_nums.e),
    }]})

    base_claims = {
        "sub": "alice", "iss": "https://auth.example", "aud": "honk-api",
        "nbf": now - 10, "exp": now + 300,
    }
    rsa_valid = sign_jwt({"alg": "RS256", "typ": "JWT", "kid": "rsa-1"}, base_claims, rsa1_priv, "RS256")
    rsa_nokid = sign_jwt({"alg": "RS256", "typ": "JWT"}, base_claims, rsa1_priv, "RS256")
    rsa_v2_valid = sign_jwt({"alg": "RS256", "typ": "JWT", "kid": "rsa-2"}, {
        "sub": "alice-v2", "iss": "https://auth.example", "aud": "honk-api", "exp": now + 300,
    }, rsa2_priv, "RS256")

    ec_claims = {
        "sub": "ec-user", "iss": "https://auth.example", "aud": ["other", "honk-api"],
        "nbf": now - 10, "exp": now + 300,
    }
    ec_valid = sign_jwt({"alg": "ES256", "typ": "JWT", "kid": "ec-1"}, ec_claims, ec_priv, "ES256")
    ec_highbit_valid, ec_leadzero_valid = find_es256_edge_tokens(
        ec_priv, {"alg": "ES256", "typ": "JWT", "kid": "ec-1"}, ec_claims
    )

    ed_valid = sign_jwt(
        {"alg": "EdDSA", "typ": "JWT", "kid": "ed-1"},
        {"sub": "ed-user", "iss": "https://auth.example", "aud": "honk-api", "exp": now + 300},
        ed_priv, "EdDSA",
    )

    # Tampered payload & tampered signature
    p_parts = rsa_valid.split(".")
    tampered_pay = b64url(json.dumps({"sub": "admin", "exp": now + 300}).encode())
    rsa_tampered_pay = f"{p_parts[0]}.{tampered_pay}.{p_parts[2]}"
    rsa_tampered_sig = rsa_valid[:-2] + ("AA" if rsa_valid[-2:] != "AA" else "BB")
    ec_tampered = ec_valid[:-2] + ("AA" if ec_valid[-2:] != "AA" else "BB")
    ed_tampered = ed_valid[:-2] + ("AA" if ed_valid[-2:] != "AA" else "BB")

    rsa_expired = sign_jwt({"alg": "RS256", "kid": "rsa-1"}, {"sub": "a", "exp": now - 60}, rsa1_priv, "RS256")
    rsa_expired_leeway = sign_jwt({"alg": "RS256", "kid": "rsa-1"}, {"sub": "a", "iss": "https://auth.example", "aud": "honk-api", "exp": now - 3}, rsa1_priv, "RS256")
    rsa_future_nbf = sign_jwt({"alg": "RS256", "kid": "rsa-1"}, {"sub": "a", "nbf": now + 60, "exp": now + 300}, rsa1_priv, "RS256")
    rsa_nbf_leeway = sign_jwt({"alg": "RS256", "kid": "rsa-1"}, {"sub": "a", "iss": "https://auth.example", "aud": "honk-api", "nbf": now + 3, "exp": now + 300}, rsa1_priv, "RS256")

    rsa_wrong_iss = sign_jwt(
        {"alg": "RS256", "kid": "rsa-1"},
        {"sub": "a", "iss": "https://evil.example", "aud": "honk-api", "exp": now + 300},
        rsa1_priv, "RS256",
    )
    rsa_aud_str_ok = rsa_valid
    rsa_aud_str_bad = sign_jwt(
        {"alg": "RS256", "kid": "rsa-1"},
        {"sub": "a", "iss": "https://auth.example", "aud": "wrong-api", "exp": now + 300},
        rsa1_priv, "RS256",
    )
    ec_aud_arr_ok = ec_valid
    ec_aud_arr_bad = sign_jwt(
        {"alg": "ES256", "kid": "ec-1"},
        {"sub": "a", "iss": "https://auth.example", "aud": ["x", "y"], "exp": now + 300},
        ec_priv, "ES256",
    )

    alg_none = sign_jwt({"alg": "none", "typ": "JWT"}, base_claims, None, "none")
    alg_hs256_rsa_pem = sign_jwt(
        {"alg": "HS256", "typ": "JWT", "kid": "rsa-1"},
        base_claims, rsa_pem.encode("ascii"), "HS256",
    )
    alg_hs256_ec_pem = sign_jwt(
        {"alg": "HS256", "typ": "JWT", "kid": "ec-1"},
        base_claims, ec_pem.encode("ascii"), "HS256",
    )
    wrong_kid = sign_jwt({"alg": "RS256", "kid": "unknown-99"}, base_claims, rsa1_priv, "RS256")

    return {
        "jwks_v1": jwks_v1,
        "jwks_v2": jwks_v2,
        "jwks_nokid": jwks_nokid,
        "rsa_pem": rsa_pem,
        "ec_pem": ec_pem,
        "ed_pem": ed_pem,
        "rsa_valid": rsa_valid,
        "rsa_nokid": rsa_nokid,
        "rsa_v2_valid": rsa_v2_valid,
        "ec_valid": ec_valid,
        "ec_highbit_valid": ec_highbit_valid,
        "ec_leadzero_valid": ec_leadzero_valid,
        "ed_valid": ed_valid,
        "rsa_tampered_pay": rsa_tampered_pay,
        "rsa_tampered_sig": rsa_tampered_sig,
        "ec_tampered": ec_tampered,
        "ed_tampered": ed_tampered,
        "rsa_expired": rsa_expired,
        "rsa_expired_leeway": rsa_expired_leeway,
        "rsa_future_nbf": rsa_future_nbf,
        "rsa_nbf_leeway": rsa_nbf_leeway,
        "rsa_wrong_iss": rsa_wrong_iss,
        "rsa_aud_str_ok": rsa_aud_str_ok,
        "rsa_aud_str_bad": rsa_aud_str_bad,
        "ec_aud_arr_ok": ec_aud_arr_ok,
        "ec_aud_arr_bad": ec_aud_arr_bad,
        "alg_none": alg_none,
        "alg_hs256_rsa_pem": alg_hs256_rsa_pem,
        "alg_hs256_ec_pem": alg_hs256_ec_pem,
        "wrong_kid": wrong_kid,
    }


def wait_port(port, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def req(port, method, path, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(method, path, headers=headers or {})
    r = c.getresponse()
    body = r.read().decode("utf-8", errors="replace")
    c.close()
    return r.status, body


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/test_jwks"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 18499
    label = sys.argv[3] if len(sys.argv) > 3 else "Release"
    print(f"=== Running JWKS/Asymmetric JWT Suite [{label}] ({binary} :{port}) ===")

    tmp = tempfile.mkdtemp(prefix="honk_jwks_")
    fix_path = os.path.join(tmp, "fixtures.json")
    try:
        fixtures = build_fixtures()
        with open(fix_path, "w") as f:
            json.dump(fixtures, f)

        # 1. Run unit + in-memory tester() suite
        uv = subprocess.run([binary, "verify", fix_path], capture_output=True, text=True, timeout=30)
        if uv.returncode != 0:
            print(uv.stdout)
            print(uv.stderr, file=sys.stderr)
            raise AssertionError(f"verify mode failed ({uv.returncode})")
        for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
            assert tok not in uv.stderr, f"sanitizer token in verify stderr: {uv.stderr}"
        print(f"  {uv.stdout.strip()}")

        # 2. Run HTTP server and test route guards + rotation
        proc = subprocess.Popen(
            [binary, "serve", str(port), fix_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            assert wait_port(port), "test_jwks server did not start in time"
            st, body = req(port, "GET", "/health")
            assert st == 200 and body == "ok", (st, body)

            # Missing Bearer -> 401
            st, _ = req(port, "GET", "/api/me")
            assert st == 401, st
            st, body = req(port, "GET", "/json-err/me")
            assert st == 401 and '"error"' in body, (st, body)

            # Valid RS256, ES256 (array aud), EdDSA -> 200
            for tok_name, exp_user in [
                ("rsa_valid", "alice"),
                ("ec_valid", "ec-user"),
                ("ec_highbit_valid", "ec-user"),
                ("ec_leadzero_valid", "ec-user"),
                ("ed_valid", "ed-user"),
                ("rsa_expired_leeway", "a"),  # /api has leeway_sec=30
                ("rsa_nbf_leeway", "a"),
            ]:
                st, body = req(port, "GET", "/api/me", {"Authorization": f"Bearer {fixtures[tok_name]}"})
                assert st == 200, (tok_name, st, body)
                data = json.loads(body)
                assert data["user"] == exp_user and data["authed"] is True, (tok_name, data)

            # Rejected tokens -> 401
            for bad_name in [
                "rsa_tampered_pay", "rsa_tampered_sig", "ec_tampered", "ed_tampered",
                "rsa_expired", "rsa_future_nbf", "rsa_wrong_iss",
                "rsa_aud_str_bad", "ec_aud_arr_bad",
                "alg_none", "alg_hs256_rsa_pem", "alg_hs256_ec_pem", "wrong_kid",
                "rsa_v2_valid",
            ]:
                st, _ = req(port, "GET", "/api/me", {"Authorization": f"Bearer {fixtures[bad_name]}"})
                assert st == 401, f"expected 401 for {bad_name}, got {st}"

            # PEM guards
            st, body = req(port, "GET", "/pem-rsa/me", {"Authorization": f"Bearer {fixtures['rsa_valid']}"})
            assert st == 200 and json.loads(body)["user"] == "alice", (st, body)
            st, _ = req(port, "GET", "/pem-rsa/me", {"Authorization": f"Bearer {fixtures['ec_valid']}"})
            assert st == 401, st
            st, _ = req(port, "GET", "/pem-rsa/me", {"Authorization": f"Bearer {fixtures['alg_hs256_rsa_pem']}"})
            assert st == 401, st

            st, body = req(port, "GET", "/pem-ec/me", {"Authorization": f"Bearer {fixtures['ec_valid']}"})
            assert st == 200 and body == "ec-user", (st, body)
            st, body = req(port, "GET", "/pem-ed/me", {"Authorization": f"Bearer {fixtures['ed_valid']}"})
            assert st == 200 and body == "ed-user", (st, body)

            # Key rotation via /rotate -> rsa_v2_valid now succeeds, rsa_valid now 401
            st, body = req(port, "POST", "/rotate")
            assert st == 200 and json.loads(body)["keys"] == 2, (st, body)
            st, body = req(port, "GET", "/api/me", {"Authorization": f"Bearer {fixtures['rsa_v2_valid']}"})
            assert st == 200 and json.loads(body)["user"] == "alice-v2", (st, body)
            st, _ = req(port, "GET", "/api/me", {"Authorization": f"Bearer {fixtures['rsa_valid']}"})
            assert st == 401, st
            st, _ = req(port, "GET", "/api/me", {"Authorization": f"Bearer {fixtures['ec_valid']}"})
            assert st == 200, st

            print("  ALL HTTP GUARD & ROTATION CHECKS PASSED")
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                _out, err = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                _out, err = proc.communicate()
        for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
            assert tok not in err, f"sanitizer token in server stderr: {err}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"=== JWKS/Asymmetric JWT Suite PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
