"""Inbound webhooks from the push and SMS providers.

Routed from config/urls.py as  path("hooks/<str:provider>/", provider_webhook).
"""
import hashlib
import hmac
import json
import logging
import os

from django.http import (
    HttpRequest,
    HttpResponse,
    HttpResponseBadRequest,
    HttpResponseForbidden,
)
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from app.notifications.tasks import record_delivery_receipt

log = logging.getLogger(__name__)

# Quillfinch (push) signs the raw body with a SHA-256 HMAC.
# Tidewren (SMS) still sends an X-Hub-Signature header computed with SHA-1 and has
# no date for moving off it, so we accept exactly that for them and nothing weaker.
PROVIDERS = {
    "quillfinch": {
        "header": "HTTP_X_QUILLFINCH_SIGNATURE",
        "prefix": "sha256=",
        "digestmod": hashlib.sha256,
    },
    "tidewren": {
        "header": "HTTP_X_HUB_SIGNATURE",
        "prefix": "sha1=",
        "digestmod": hashlib.sha1,
    },
}


def _secret_for(provider: str) -> bytes:
    value = os.environ.get(f"{provider.upper()}_WEBHOOK_SECRET")
    if not value:
        raise RuntimeError(f"webhook secret for {provider} is not configured")
    return value.encode("utf-8")


def signature_ok(provider: str, body: bytes, received: str | None) -> bool:
    spec = PROVIDERS[provider]
    if not received or not received.startswith(spec["prefix"]):
        return False
    mac = hmac.new(_secret_for(provider), msg=body, digestmod=spec["digestmod"])
    expected = spec["prefix"] + mac.hexdigest()
    return hmac.compare_digest(expected, received)


@csrf_exempt
@require_POST
def provider_webhook(request: HttpRequest, provider: str) -> HttpResponse:
    if provider not in PROVIDERS:
        return HttpResponseBadRequest("unknown provider")

    received = request.META.get(PROVIDERS[provider]["header"])
    if not signature_ok(provider, request.body, received):
        log.warning("webhook signature mismatch from %s", provider)
        return HttpResponseForbidden()

    try:
        event = json.loads(request.body)
    except json.JSONDecodeError:
        return HttpResponseBadRequest("body is not JSON")

    record_delivery_receipt.delay(provider, event)
    return HttpResponse(status=204)
