"""Inbound payment-provider webhooks: authenticate first, parse second."""
from __future__ import annotations

import hmac
import os
import time
from dataclasses import dataclass
from hashlib import sha256, sha512
from typing import Callable, Mapping

from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from billing_api.integrations import dispatch

STRIPE_TOLERANCE_SECONDS = 300


@dataclass(frozen=True)
class Provider:
    header: str
    secret_setting: str
    digestmod: Callable
    timestamped: bool = False


PROVIDERS: Mapping[str, Provider] = {
    "stripe": Provider("Stripe-Signature", "STRIPE_WEBHOOK_SECRET", sha256, timestamped=True),
    "paystack": Provider("X-Paystack-Signature", "PAYSTACK_SECRET_KEY", sha512),
}


def _parse_stripe_header(value: str) -> tuple[int, list[str]]:
    ts, candidates = 0, []
    for part in value.split(","):
        key, _, val = part.strip().partition("=")
        if key == "t" and val.isdigit():
            ts = int(val)
        elif key == "v1":
            candidates.append(val)
    return ts, candidates


def _expected(provider: Provider, body: bytes, ts: int | None = None) -> str:
    secret = os.environ[provider.secret_setting].encode("utf-8")
    message = f"{ts}.".encode("ascii") + body if provider.timestamped else body
    return hmac.new(secret, message, provider.digestmod).hexdigest()


def authentic(name: str, headers: Mapping[str, str], body: bytes) -> bool:
    provider = PROVIDERS[name]
    received = headers.get(provider.header, "")
    if not received:
        return False

    if provider.timestamped:
        ts, candidates = _parse_stripe_header(received)
        if not candidates or abs(time.time() - ts) > STRIPE_TOLERANCE_SECONDS:
            return False
        expected = _expected(provider, body, ts)
        return any(hmac.compare_digest(expected, c) for c in candidates)

    return hmac.compare_digest(_expected(provider, body), received.lower())


@csrf_exempt
@require_POST
def receive(request: HttpRequest, provider: str) -> HttpResponse:
    if provider not in PROVIDERS:
        return JsonResponse({"error": "unknown provider"}, status=404)
    if not authentic(provider, request.headers, request.body):
        return HttpResponseForbidden("bad signature")
    dispatch.enqueue(provider, request.body)
    return HttpResponse(status=204)
