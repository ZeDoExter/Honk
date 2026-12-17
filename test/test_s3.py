#!/usr/bin/env python3
"""End-to-end S3 SigV4 + Outbound Multipart Form-Data test harness.

Usage: python3 test/test_s3.py <test_s3_bin> [label]
"""

from email.parser import BytesParser
from email.policy import default as email_default
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import subprocess
import sys
import threading
import time
import urllib.parse

ACCESS_KEY = "AKIAHONKTEST123456"
SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYHONKSECRET"
REGION = "us-east-1"
BUCKET = "honk-media"


def sigv4_signing_key(secret_key: str, date8: str, region: str, service: str = "s3") -> bytes:
    k_date = hmac.new(("AWS4" + secret_key).encode("utf-8"), date8.encode("utf-8"), hashlib.sha256).digest()
    k_region = hmac.new(k_date, region.encode("utf-8"), hashlib.sha256).digest()
    k_service = hmac.new(k_region, service.encode("utf-8"), hashlib.sha256).digest()
    return hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()


def sigv4_uri_encode(text: str, encode_slash: bool = True) -> str:
    unreserved = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")
    out = []
    for b in text.encode("utf-8"):
        if b in unreserved or (not encode_slash and b == ord("/")):
            out.append(chr(b))
        else:
            out.append(f"%{b:02X}")
    return "".join(out)


def verify_sigv4_presigned(method: str, raw_target: str, headers: dict, now_override=None):
    """Independently verify AWS SigV4 query-string presigned request."""
    parts = urllib.parse.urlsplit(raw_target)
    raw_path = parts.path or "/"
    pairs = []
    sig = None
    for item in parts.query.split("&") if parts.query else []:
        if not item:
            continue
        k, _, v = item.partition("=")
        k_dec = urllib.parse.unquote(k)
        v_dec = urllib.parse.unquote(v)
        if k_dec == "X-Amz-Signature":
            sig = v_dec
        else:
            pairs.append((sigv4_uri_encode(k_dec, True), sigv4_uri_encode(v_dec, True), k_dec, v_dec))

    qmap = {k_dec: v_dec for _, _, k_dec, v_dec in pairs}
    if qmap.get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256":
        return False, "InvalidAlgorithm"
    cred = qmap.get("X-Amz-Credential", "")
    cred_parts = cred.split("/")
    if len(cred_parts) != 5 or cred_parts[0] != ACCESS_KEY or cred_parts[2] != REGION or cred_parts[3] != "s3" or cred_parts[4] != "aws4_request":
        return False, "InvalidCredential"
    date8 = cred_parts[1]
    amz_date = qmap.get("X-Amz-Date", "")
    if len(amz_date) != 16 or not amz_date.startswith(date8) or amz_date[8] != "T" or amz_date[15] != "Z":
        return False, "InvalidDate"
    try:
        req_ts = int(time.mktime(time.strptime(amz_date, "%Y%m%dT%H%M%SZ")) - time.timezone)
    except ValueError:
        return False, "InvalidDate"

    try:
        expires = int(qmap.get("X-Amz-Expires", "0"))
    except ValueError:
        return False, "InvalidExpires"
    now_ts = now_override if now_override is not None else int(time.time())
    if expires <= 0 or now_ts - req_ts > expires:
        return False, "RequestExpired"

    signed_hdrs_str = qmap.get("X-Amz-SignedHeaders", "")
    if not signed_hdrs_str or not sig:
        return False, "MissingParams"
    signed_hdrs = signed_hdrs_str.split(";")
    if signed_hdrs != sorted(signed_hdrs):
        return False, "UnsortedSignedHeaders"

    lower_hdrs = {k.lower(): " ".join(v.strip().split()) for k, v in headers.items()}
    canon_hdrs = ""
    for h in signed_hdrs:
        if h not in lower_hdrs:
            return False, f"MissingHeader:{h}"
        canon_hdrs += f"{h}:{lower_hdrs[h]}\n"

    pairs.sort(key=lambda x: (x[0], x[1]))
    canon_qs = "&".join(f"{ek}={ev}" for ek, ev, _, _ in pairs)
    canon_req = f"{method}\n{raw_path}\n{canon_qs}\n{canon_hdrs}\n{signed_hdrs_str}\nUNSIGNED-PAYLOAD"

    sts = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{date8}/{REGION}/s3/aws4_request\n"
        + hashlib.sha256(canon_req.encode("utf-8")).hexdigest()
    )
    k_sign = sigv4_signing_key(SECRET_KEY, date8, REGION)
    expected = hmac.new(k_sign, sts.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return False, "SignatureDoesNotMatch"
    return True, "OK"


def verify_sigv4_headers(method: str, raw_target: str, headers: dict, body: bytes):
    """Independently verify AWS SigV4 Authorization-header request."""
    lower_hdrs = {k.lower(): v.strip() for k, v in headers.items()}
    auth = lower_hdrs.get("authorization", "")
    if not auth.startswith("AWS4-HMAC-SHA256 "):
        return False, "MissingAuth"

    fields = {}
    for part in auth[len("AWS4-HMAC-SHA256 "):].split(","):
        k, _, v = part.strip().partition("=")
        fields[k.strip()] = v.strip()

    cred = fields.get("Credential", "")
    cred_parts = cred.split("/")
    if len(cred_parts) != 5 or cred_parts[0] != ACCESS_KEY or cred_parts[2] != REGION or cred_parts[3] != "s3" or cred_parts[4] != "aws4_request":
        return False, "SignatureDoesNotMatch"
    date8 = cred_parts[1]

    amz_date = lower_hdrs.get("x-amz-date", "")
    if not amz_date.startswith(date8):
        return False, "SignatureDoesNotMatch"

    payload_sha = hashlib.sha256(body).hexdigest()
    if lower_hdrs.get("x-amz-content-sha256", "") != payload_sha:
        return False, "XAmzContentSHA256Mismatch"

    signed_hdrs_str = fields.get("SignedHeaders", "")
    sig = fields.get("Signature", "")
    if not signed_hdrs_str or not sig:
        return False, "SignatureDoesNotMatch"
    signed_hdrs = signed_hdrs_str.split(";")
    if signed_hdrs != sorted(signed_hdrs):
        return False, "SignatureDoesNotMatch"

    canon_hdrs = ""
    for h in signed_hdrs:
        if h not in lower_hdrs:
            return False, "SignatureDoesNotMatch"
        canon_hdrs += f"{h}:{' '.join(lower_hdrs[h].split())}\n"

    parts = urllib.parse.urlsplit(raw_target)
    raw_path = parts.path or "/"
    canon_qs = ""
    if parts.query:
        qitems = []
        for item in parts.query.split("&"):
            if item:
                k, _, v = item.partition("=")
                qitems.append((sigv4_uri_encode(urllib.parse.unquote(k), True),
                               sigv4_uri_encode(urllib.parse.unquote(v), True)))
        qitems.sort()
        canon_qs = "&".join(f"{k}={v}" for k, v in qitems)

    canon_req = f"{method}\n{raw_path}\n{canon_qs}\n{canon_hdrs}\n{signed_hdrs_str}\n{payload_sha}"
    sts = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{date8}/{REGION}/s3/aws4_request\n"
        + hashlib.sha256(canon_req.encode("utf-8")).hexdigest()
    )
    k_sign = sigv4_signing_key(SECRET_KEY, date8, REGION)
    expected = hmac.new(k_sign, sts.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return False, "SignatureDoesNotMatch"
    return True, "OK"


class MockS3State:
    def __init__(self):
        self.lock = threading.Lock()
        self.objects = {}
        self.rejected_403 = 0
        self.multipart_posts = []
        self.pool_mp_reqs = 0


def make_handler(state: MockS3State):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _read_body(self) -> bytes:
            n = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(n) if n > 0 else b""

        def _send(self, code: int, body: bytes = b"", headers=None, send_body: bool = True):
            self.send_response(code)
            if headers:
                for k, v in headers.items():
                    self.send_header(k, v)
            if code != 204:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if send_body and code != 204 and body:
                self.wfile.write(body)

        def _handle_multipart(self, is_pool: bool):
            body = self._read_body()
            ctype = self.headers.get("Content-Type", "")
            assert ctype.startswith("multipart/form-data; boundary=----HonkBoundary"), ctype
            boundary = ctype.split("boundary=", 1)[1]
            assert len(boundary) == 48, boundary
            raw_msg = f"Content-Type: {ctype}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin1") + body
            msg = BytesParser(policy=email_default).parsebytes(raw_msg)
            assert msg.is_multipart()
            parsed_parts = []
            for part in msg.iter_parts():
                cd_name = part.get_param("name", header="content-disposition")
                cd_fn = part.get_filename()
                pct = part.get_content_type()
                payload = part.get_payload(decode=True)
                parsed_parts.append((cd_name, cd_fn, pct, payload))
            with state.lock:
                state.multipart_posts.append((self.path, parsed_parts))
                if is_pool:
                    state.pool_mp_reqs += 1
                    resp_str = f"parts={len(parsed_parts)}|reqs={state.pool_mp_reqs}"
                else:
                    resp_str = f"parts={len(parsed_parts)}"
            self._send(200, resp_str.encode("utf-8"))

        def _handle_s3(self, method: str):
            body = b"" if method in ("GET", "HEAD", "DELETE") else self._read_body()
            hdrs = {k: v for k, v in self.headers.items()}
            if "X-Amz-Algorithm=" in self.path:
                ok, reason = verify_sigv4_presigned(method, self.path, hdrs)
            else:
                ok, reason = verify_sigv4_headers(method, self.path, hdrs, body)
            if not ok:
                with state.lock:
                    state.rejected_403 += 1
                err_xml = f"<Error><Code>{reason}</Code></Error>".encode("utf-8")
                self._send(403, err_xml, {"Content-Type": "application/xml"})
                return

            raw_path = urllib.parse.urlsplit(self.path).path
            prefix = f"/{BUCKET}/"
            if not raw_path.startswith(prefix):
                self._send(404, b"NoSuchBucket")
                return
            key = urllib.parse.unquote(raw_path[len(prefix):])

            with state.lock:
                if method == "PUT":
                    ct = self.headers.get("Content-Type", "application/octet-stream")
                    cc = self.headers.get("Cache-Control", "")
                    state.objects[key] = (body, ct, cc)
                    self._send(200, b"", {"ETag": f'"{hashlib.md5(body).hexdigest()}"'})
                elif method == "HEAD":
                    item = state.objects.get(key)
                    if item is None:
                        self._send(404, b"", send_body=False)
                    else:
                        obj, ct, cc = item
                        rh = {"Content-Type": ct}
                        if cc:
                            rh["Cache-Control"] = cc
                        self._send(200, obj, rh, send_body=False)
                elif method == "GET":
                    item = state.objects.get(key)
                    if item is None:
                        self._send(404, b"NoSuchKey")
                    else:
                        obj, ct, cc = item
                        rh = {"Content-Type": ct}
                        if cc:
                            rh["Cache-Control"] = cc
                        self._send(200, obj, rh)
                elif method == "DELETE":
                    state.objects.pop(key, None)
                    self._send(204, b"")
                else:
                    self._send(405, b"MethodNotAllowed")

        def do_PUT(self):
            self._handle_s3("PUT")

        def do_GET(self):
            self._handle_s3("GET")

        def do_HEAD(self):
            self._handle_s3("HEAD")

        def do_DELETE(self):
            self._handle_s3("DELETE")

        def do_POST(self):
            if self.path == "/multipart":
                self._handle_multipart(False)
            elif self.path == "/multipart-pool":
                self._handle_multipart(True)
            else:
                self._read_body()
                self._send(404, b"NotFound")

        def log_message(self, *args):
            pass

    return Handler


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./test/test_s3"
    label = sys.argv[2] if len(sys.argv) > 2 else "Release"
    print(f"=== Running S3 SigV4 + Multipart Suite [{label}] ({binary}) ===")

    state = MockS3State()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    expected_webp = b"RIFF\x2a\x00\x00\x00WEBPVP8 " + bytes(range(256))

    env = dict(os.environ)
    env["S3_ENDPOINT"] = f"http://127.0.0.1:{port}"
    env["S3_REGION"] = REGION
    env["S3_BUCKET"] = BUCKET
    env["S3_ACCESS_KEY"] = ACCESS_KEY
    env["S3_SECRET_KEY"] = SECRET_KEY
    env["S3_PATH_STYLE"] = "1"

    try:
        r = subprocess.run([binary, str(port)], capture_output=True, text=True, timeout=60, env=env)
        assert r.returncode == 0, (r.stdout, r.stderr)
        for tok in ("AddressSanitizer", "UndefinedBehaviorSanitizer", "LeakSanitizer"):
            assert tok not in r.stderr, r.stderr
        assert "ALL S3 + MULTIPART TESTS PASSED" in r.stdout, r.stdout

        # Verify virtual-hosted presigned URL signature emitted by test_s3.goose
        vhost_lines = [ln for ln in r.stdout.splitlines() if ln.startswith("VHOST_PRESIGN=")]
        assert len(vhost_lines) == 1, r.stdout
        vhost_url = vhost_lines[0].split("=", 1)[1].strip()
        vp = urllib.parse.urlsplit(vhost_url)
        assert vp.scheme == "https" and vp.netloc == f"{BUCKET}.s3.{REGION}.amazonaws.com", vhost_url
        assert vp.path == "/uploads/2026/cat%20photo.webp", vp.path
        vok, vreason = verify_sigv4_presigned(
            "GET",
            vp.path + "?" + vp.query,
            {"Host": vp.netloc},
            now_override=1700000050,
        )
        assert vok, f"virtual-hosted presign failed SigV4 check: {vreason} ({vhost_url})"

        with state.lock:
            assert state.rejected_403 == 4, f"expected 4 SigV4 rejections (put, get, tamper, expired), got {state.rejected_403}"
            assert "uploads/2026/cat photo.webp" not in state.objects  # deleted
            assert state.objects["docs/2026/cat+dog (v1) แมว.txt"][0] == b"hello-utf8-sigv4-payload"
            assert state.objects["uploads/2026/pooled.bin"][0] == b"pooled-s3-binary-0123456789"
            assert state.objects["presigned/2026/avatar photo.webp"][0] == expected_webp

            assert len(state.multipart_posts) == 3, len(state.multipart_posts)
            mp0_path, mp0_parts = state.multipart_posts[0]
            assert mp0_path == "/multipart"
            assert mp0_parts[0] == ("title", None, "text/plain", b"Honk Multipart")
            assert mp0_parts[1] == ("bad_field__name", None, "text/plain", b"safe-val")
            assert mp0_parts[2] == ("avatar", "cat_evil__.webp", "image/webp", expected_webp)
            for idx in (1, 2):
                mp_path, mp_parts = state.multipart_posts[idx]
                assert mp_path == "/multipart-pool"
                assert mp_parts[1] == ("blob", "pic.webp", "image/webp", expected_webp)

        print("  [PASS] Header-signed PUT/HEAD/GET/DELETE (binary WebP + nested space + UTF-8 + pool)")
        print("  [PASS] Presigned PUT/GET (path-style + virtual-hosted SigV4 + tamper/expiry 403 rejection)")
        print("  [PASS] Outbound Multipart Form-Data (CSPRNG boundary + sanitization + pool)")
    finally:
        srv.shutdown()
        srv.server_close()
    print(f"=== S3 SIGV4 + MULTIPART SUITE PASSED [{label}] ===\n")


if __name__ == "__main__":
    main()
