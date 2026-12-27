"""
Local dev & API server for RaidR website + Razorpay Standard Checkout (Test/Live).

Endpoints:
    POST /api/razorpay/create-order    -> Creates a Razorpay order server-side using RAZORPAY_KEY_ID / SECRET
    POST /api/razorpay/verify-payment  -> Verifies HMAC SHA256 payment signature

Reads RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET from environment variables or ../.env.local.
Never exposes RAZORPAY_KEY_SECRET to the browser.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
WEBSITE_DIR = ROOT / "website"
ENV_LOCAL = ROOT / ".env.local"


def _load_env_local() -> None:
    if not ENV_LOCAL.is_file():
        return
    for line in ENV_LOCAL.read_text(encoding="utf-8").splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#") or "=" not in raw:
            continue
        k, v = raw.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


_load_env_local()

SERVER_PRICE_SUBUNITS = int(os.environ.get("RAZORPAY_AMOUNT_SUBUNITS", "450"))  # $4.50 USD
SERVER_CURRENCY = os.environ.get("RAZORPAY_CURRENCY", "USD").upper()


class RaidRHandler(SimpleHTTPRequestHandler):
    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def do_POST(self) -> None:
        if self.path == "/api/razorpay/create-order":
            self._handle_create_order()
            return
        if self.path == "/api/razorpay/verify-payment":
            self._handle_verify_payment()
            return
        self._send_json(404, {"error": "Not found"})

    def _handle_create_order(self) -> None:
        key_id = os.environ.get("RAZORPAY_KEY_ID", "").strip()
        key_secret = os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
        if not key_id or not key_secret:
            self._send_json(500, {"error": "Server missing RAZORPAY_KEY_ID or RAZORPAY_KEY_SECRET"})
            return

        receipt = f"raidr_{int(time.time())}_{uuid.uuid4().hex[:8]}"
        order_payload = json.dumps({
            "amount": SERVER_PRICE_SUBUNITS,  # Server-side price only — never trust client amount
            "currency": SERVER_CURRENCY,
            "receipt": receipt,
        }).encode("utf-8")

        auth = base64.b64encode(f"{key_id}:{key_secret}".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(
            "https://api.razorpay.com/v1/orders",
            data=order_payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Basic {auth}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self._send_json(200, {
                    "order_id": data["id"],
                    "amount": data["amount"],
                    "currency": data["currency"],
                    "key_id": key_id,
                    "receipt": receipt,
                })
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="ignore")
            self._send_json(exc.code, {"error": "Razorpay order creation failed", "details": err_body})
        except Exception as exc:
            self._send_json(502, {"error": f"Failed to reach Razorpay: {exc}"})

    def _handle_verify_payment(self) -> None:
        key_secret = os.environ.get("RAZORPAY_KEY_SECRET", "").strip()
        if not key_secret:
            self._send_json(500, {"verified": False, "error": "Server missing RAZORPAY_KEY_SECRET"})
            return

        body = self._read_json()
        order_id = str(body.get("razorpay_order_id", "")).strip()
        payment_id = str(body.get("razorpay_payment_id", "")).strip()
        signature = str(body.get("razorpay_signature", "")).strip()
        if not order_id or not payment_id or not signature:
            self._send_json(400, {"verified": False, "error": "Missing required payment verification fields"})
            return

        message = f"{order_id}|{payment_id}".encode("utf-8")
        expected = hmac.new(key_secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
        if hmac.compare_digest(expected, signature):
            self._send_json(200, {
                "verified": True,
                "order_id": order_id,
                "payment_id": payment_id,
                "message": "Payment verified successfully.",
            })
        else:
            self._send_json(400, {"verified": False, "error": "Invalid payment signature."})


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    handler = partial(RaidRHandler, directory=str(WEBSITE_DIR))
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    print(f"RaidR local site + Razorpay API running at http://localhost:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
