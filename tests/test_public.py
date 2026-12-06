"""Public acceptance tests for SCEP enrollment."""

from __future__ import annotations

import base64
import hashlib

import pytest

from scepenroll import (
    STAGES,
    bind_cert,
    check_challenge,
    check_response,
    compile_config,
    derive_transaction,
    parse_envelope,
    profile,
    run_enroll,
    select_ca,
)

CA_SUBJECT = "CN=SCEP CA"
CA_ISSUER = "CN=SCEP Root"
CA_SERIAL = "0a1b2c3d4e5f6071"
SUBJECT = "CN=Device One"
KEY = "key-0001"
NONCE = "a1b2c3d4e5f60718"
CERT_SERIAL = "1122334455667788"


def b64(text):
    return base64.b64encode(text.encode("ascii")).decode("ascii")


def transaction_id():
    material = "{}|{}|{}".format(CA_SUBJECT, CA_SERIAL, SUBJECT)
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:32].upper()


def config(**over):
    raw = {
        "ca_subject": CA_SUBJECT,
        "ca_issuer": CA_ISSUER,
        "ca_serial": CA_SERIAL,
        "digest": "sha256",
        "lifetime": 7200,
        "skew": 2,
    }
    raw.update(over)
    return {"scep": raw}


def envelope(**over):
    raw = {
        "message_type": "19",
        "content_type": "application/x-pki-message",
        "payload": b64("csr:%s:%s" % (SUBJECT, KEY)),
        "nonce": NONCE,
    }
    raw.update(over)
    return raw


def ca(**over):
    raw = {
        "subject": CA_SUBJECT,
        "issuer": CA_ISSUER,
        "serial": CA_SERIAL,
        "key_usage": ["keyCertSign", "cRLSign"],
    }
    raw.update(over)
    return raw


def challenge(**over):
    raw = {"password": "secret-pass-01", "attempts": 1}
    raw.update(over)
    return raw


def response(**over):
    raw = {
        "message_type": "3",
        "pki_status": "0",
        "recipient_nonce": NONCE,
        "transaction_id": transaction_id(),
    }
    raw.update(over)
    return raw


def cert(**over):
    raw = {
        "subject": SUBJECT,
        "key_id": KEY,
        "serial": CERT_SERIAL,
        "not_before": 1000,
        "not_after": 4600,
    }
    raw.update(over)
    return raw


def ready(**over):
    return compile_config(config(**over))


def parsed(**over):
    return parse_envelope(ready(), envelope(**over), 1000)


def selected(**over):
    return select_ca(parsed(), ca(**over))


def transacted():
    return derive_transaction(selected())


def challenged(**over):
    return check_challenge(transacted(), challenge(**over))


def responded(**over):
    return check_response(challenged(), response(**over))


def test_envelope_type_and_content_are_exact():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["request_type"] == "19"
    assert front["pki_message"] == "application/x-pki-message"
    assert front["attempts"] == 3
    assert parsed()["state"] == "parsed"

    with pytest.raises(ValueError):
        parse_envelope(ready(), envelope(message_type="20"), 1000)
    with pytest.raises(ValueError):
        parse_envelope(ready(), envelope(content_type="application/x-pki-message; charset=utf-8"), 1000)


def test_transaction_id_is_uppercase_sha256_prefix():
    value = transacted()["transaction_id"]
    assert value == transaction_id()
    assert len(value) == 32 and value.upper() == value
    assert value != value.lower()


def test_challenge_length_and_attempt_budget():
    with pytest.raises(ValueError):
        check_challenge(transacted(), challenge(password="secret"))
    state = check_challenge(transacted(), challenge(attempts=4))
    assert state["state"] == "skipped" and state["reason"] == "attempts"
    assert challenged()["state"] == "challenged"


def test_ca_issuer_and_pki_status():
    state = select_ca(parsed(), ca(issuer="CN=Rogue Root"))
    assert state["state"] == "skipped" and state["reason"] == "issuer"

    pending = check_response(challenged(), response(pki_status="3"))
    assert pending["state"] == "skipped" and pending["reason"] == "status"
    assert responded()["state"] == "responded"


def test_binding_is_bounded_and_replay_safe():
    done = run_enroll(config(), envelope(), ca(), challenge(), response(), cert(), [], 1000)
    assert done["state"] == "bound" and done["stages"] == list(STAGES)
    assert done["subject"] == SUBJECT and done["serial"] == CERT_SERIAL
    assert done == run_enroll(config(), envelope(), ca(), challenge(), response(), cert(), [], 1000)

    replay = run_enroll(config(), envelope(), ca(), challenge(), response(), cert(), [CERT_SERIAL, "deadbeefdeadbeef"], 1000)
    assert replay["state"] == "skipped" and replay["reason"] == "replay"