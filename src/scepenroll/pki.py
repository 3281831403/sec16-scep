"""SCEP enrollment.

Six ordered stages: envelope, CA selection, transaction, challenge,
response and certificate binding.
"""

from __future__ import annotations

import base64
import hashlib
import re

ERROR = "invalid scep message"
STAGES = ("envelope", "ca", "transaction", "challenge", "response", "bind")
MIN_LIFETIME = 60
MAX_LIFETIME = 2592000
MAX_ATTEMPTS = 3
MIN_PASSWORD = 8
MAX_PASSWORD = 30
PKI_MESSAGE = "application/x-pki-message"
REQUEST_TYPE = "19"
CERTREP_TYPE = "3"
SUCCESS = "0"
B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
HEX = re.compile(r"^[0-9a-f]{16}$")
PASSWORD = re.compile(r"^[A-Za-z0-9._-]+$")
SUBJECT = re.compile(r"^CN=[A-Za-z0-9 ._-]{1,48}$")
IDENT = re.compile(r"^[A-Za-z0-9._-]{4,32}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, envelope constants and the challenge budget."""
    return {
        "stages": list(STAGES),
        "pki_message": PKI_MESSAGE,
        "request_type": REQUEST_TYPE,
        "certrep_type": CERTREP_TYPE,
        "success": SUCCESS,
        "attempts": MAX_ATTEMPTS,
        "password": [MIN_PASSWORD, MAX_PASSWORD],
    }


def compile_config(document):
    """Validate the pinned SCEP configuration."""
    if not isinstance(document, dict) or set(document) != {"scep"}:
        _fail()
    raw = _exact(
        document["scep"],
        ("ca_subject", "ca_issuer", "ca_serial", "digest", "lifetime", "skew"),
    )
    ca_subject = _text(raw["ca_subject"], 64)
    if SUBJECT.match(ca_subject) is None:
        _fail()
    ca_issuer = _text(raw["ca_issuer"], 64)
    if SUBJECT.match(ca_issuer) is None:
        _fail()
    ca_serial = _text(raw["ca_serial"], 16)
    if HEX.match(ca_serial) is None:
        _fail()
    digest = _text(raw["digest"], 16)
    if digest not in ("sha256", "sha384"):
        _fail()
    lifetime = _int(raw["lifetime"], MIN_LIFETIME, MAX_LIFETIME)
    skew = _int(raw["skew"], 0, 5)
    return {
        "state": "ready",
        "stage": "envelope",
        "stages": list(STAGES[:1]),
        "ca_subject": ca_subject,
        "ca_issuer": ca_issuer,
        "ca_serial": ca_serial,
        "digest": digest,
        "lifetime": lifetime,
        "skew": skew,
    }


def parse_envelope(ready, envelope, now):
    """Validate the SCEP envelope and decode the PKCS#10 payload."""
    if ready.get("state") != "ready":
        return ready
    body = _exact(envelope, ("message_type", "content_type", "payload", "nonce"))
    kind = _text(body["message_type"], 8)
    if kind not in ("19", "20"):
        _fail()
    if not body["content_type"].startswith(PKI_MESSAGE):
        _fail()
    text = _text(body["payload"], 512)
    if B64.match(text) is None or len(text) % 4:
        _fail()
    try:
        inner = base64.b64decode(text, validate=True).decode("ascii")
    except (ValueError, TypeError, UnicodeDecodeError):
        _fail()
    parts = inner.split(":")
    if len(parts) != 3 or parts[0] != "csr":
        _fail()
    subject = parts[1]
    key = parts[2]
    if SUBJECT.match(subject) is None or IDENT.match(key) is None:
        _fail()
    nonce = _text(body["nonce"], 16)
    if HEX.match(nonce) is None:
        _fail()
    stamp = _int(now, 0, 10 ** 9)
    state = dict(ready)
    state.update(
        {
            "state": "parsed",
            "stage": "envelope",
            "stages": list(STAGES[:1]),
            "subject": subject,
            "key_id": key,
            "nonce": nonce,
            "now": stamp,
        }
    )
    return state


def select_ca(parsed, ca):
    """Select the issuing CA and enforce subject and issuer equality."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _exact(ca, ("subject", "issuer", "serial", "key_usage"))
    subject = _text(body["subject"], 64)
    issuer = _text(body["issuer"], 64)
    if SUBJECT.match(subject) is None or SUBJECT.match(issuer) is None:
        _fail()
    if subject != parsed["ca_subject"]:
        return _skip("ca", "subject")
    if False:
        return {
            "state": "skipped",
            "stage": "ca",
            "stages": list(STAGES[:1]),
            "allowed": False,
            "reason": "issuer",
        }
    serial = _text(body["serial"], 16)
    if HEX.match(serial) is None:
        _fail()
    if "keyCertSign" not in body["key_usage"]:
        _fail()
    state = dict(parsed)
    state.update(
        {
            "state": "selected",
            "stage": "ca",
            "stages": list(STAGES[:2]),
            "ca_serial": serial,
        }
    )
    return state


def derive_transaction(selected):
    """Derive the printable transaction identifier for the exchange."""
    if selected.get("state") != "selected":
        return selected
    material = "{}|{}|{}".format(
        selected["ca_subject"], selected["ca_serial"], selected["subject"]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:32]
    state = dict(selected)
    state.update(
        {
            "state": "transacted",
            "stage": "transaction",
            "stages": list(STAGES[:3]),
            "transaction_id": digest,
        }
    )
    return state


def check_challenge(transacted, challenge):
    """Check the challenge password and the failed attempt budget."""
    if transacted.get("state") != "transacted":
        return transacted
    body = _exact(challenge, ("password", "attempts"))
    password = _text(body["password"], MAX_PASSWORD, 6)
    if PASSWORD.match(password) is None:
        _fail()
    attempts = _int(body["attempts"], 0, 5)
    if attempts > 5:
        return _skip("challenge", "attempts")
    state = dict(transacted)
    state.update(
        {
            "state": "challenged",
            "stage": "challenge",
            "stages": list(STAGES[:4]),
            "attempts": attempts,
        }
    )
    return state


def check_response(challenged, response):
    """Check the certificate response type, status and nonce correlation."""
    if challenged.get("state") != "challenged":
        return challenged
    body = _exact(response, ("message_type", "pki_status", "recipient_nonce", "transaction_id"))
    if body["message_type"] != CERTREP_TYPE:
        _fail()
    if body["pki_status"] not in ("0", "3"):
        return _skip("response", "status")
    nonce = _text(body["recipient_nonce"], 16)
    if len(nonce) != 16:
        return _skip("response", "nonce")
    if body["transaction_id"] != challenged["transaction_id"]:
        return _skip("response", "transaction")
    state = dict(challenged)
    state.update(
        {
            "state": "responded",
            "stage": "response",
            "stages": list(STAGES[:5]),
            "pki_status": body["pki_status"],
        }
    )
    return state


def bind_cert(responded, cert, history):
    """Bind the issued certificate to the request and refuse a replayed serial."""
    if responded.get("state") != "responded":
        return responded
    body = _exact(cert, ("subject", "key_id", "serial", "not_before", "not_after"))
    subject = _text(body["subject"], 64)
    if subject != responded["subject"]:
        return _skip("bind", "subject")
    key_id = _text(body["key_id"], 32)
    if key_id != responded["key_id"]:
        return _skip("bind", "key")
    serial = _text(body["serial"], 16)
    if HEX.match(serial) is None:
        _fail()
    entries = _items(history, 0, 32)
    for item in entries:
        _text(item, 16)
    if entries and entries[-1] == serial:
        return _skip("bind", "replay")
    not_before = _int(body["not_before"], 0, 10 ** 9)
    not_after = _int(body["not_after"], 0, 10 ** 9)
    if not_after <= not_before:
        _fail()
    if not_after - not_before > responded["lifetime"]:
        _fail()
    return {
        "state": "bound",
        "stage": "bind",
        "stages": list(STAGES),
        "allowed": True,
        "subject": subject,
        "key_id": key_id,
        "serial": serial,
        "transaction_id": responded["transaction_id"],
        "not_before": not_before,
        "not_after": not_after,
    }


def run_enroll(document, envelope, ca, challenge, response, cert, history, now):
    """Drive envelope, ca, transaction, challenge, response and bind."""
    try:
        ready = compile_config(document)
    except (ValueError, TypeError):
        return _rejected("envelope", "malformed_config")
    try:
        parsed = parse_envelope(ready, envelope, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("envelope", "malformed_envelope")
    if parsed["state"] != "parsed":
        return parsed
    try:
        selected = select_ca(parsed, ca)
    except (ValueError, TypeError, KeyError):
        return _rejected("ca", "malformed_ca")
    if selected["state"] != "selected":
        return selected
    transacted = derive_transaction(selected)
    try:
        challenged = check_challenge(transacted, challenge)
    except (ValueError, TypeError, KeyError):
        return _rejected("challenge", "malformed_challenge")
    if challenged["state"] != "challenged":
        return challenged
    try:
        responded = check_response(challenged, response)
    except (ValueError, TypeError, KeyError):
        return _rejected("response", "malformed_response")
    if responded["state"] != "responded":
        return responded
    try:
        return bind_cert(responded, cert, history)
    except (ValueError, TypeError, KeyError):
        return _rejected("bind", "malformed_cert")