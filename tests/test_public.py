"""Public smoke tests for FIDO2 credential selection."""

from __future__ import annotations

import pytest

from fido2sel import (
    STAGES,
    check_flags,
    check_rp_id,
    filter_credentials,
    parse_allow_list,
    parse_request,
    score_credential,
    select_credential,
    run_selection,
)

REQUEST = (
    "rpId=example.org\n"
    "challenge=c0a1b2c3d4e5f6a7b8c9d0e1f2\n"
    "userVerification=required\n"
    "residentKey=preferred\n"
    "transports=internal,hybrid\n"
    "timeout=60000\n"
)
ALLOW = (
    "id=cred-a1;rpId=example.org;transports=internal;alg=-7;uv=1;rk=1;up=1;be=0;bs=0\n"
    "id=cred-b2;rpId=example.org;transports=hybrid;alg=-257;uv=1;rk=0;up=1;be=0;bs=0\n"
)


def _request(**over):
    fields = {
        "rpId": "example.org",
        "challenge": "c0a1b2c3d4e5f6a7b8c9d0e1f2",
        "userVerification": "required",
        "residentKey": "preferred",
        "transports": "internal,hybrid",
        "timeout": "60000",
    }
    fields.update(over)
    return "".join("%s=%s\n" % (key, fields[key]) for key in (
        "rpId", "challenge", "userVerification", "residentKey", "transports", "timeout"))


def _entry(**over):
    fields = {
        "id": "cred-a1",
        "rpId": "example.org",
        "transports": "internal",
        "alg": "-7",
        "uv": "1",
        "rk": "0",
        "up": "1",
        "be": "0",
        "bs": "0",
    }
    fields.update(over)
    return ";".join("%s=%s" % (key, fields[key]) for key in (
        "id", "rpId", "transports", "alg", "uv", "rk", "up", "be", "bs")) + "\n"


def test_request_shape_and_limits() -> None:
    request = parse_request(REQUEST)
    assert request["rpId"] == "example.org"
    assert request["transports"] == ("internal", "hybrid")
    assert request["timeout"] == 60000
    with pytest.raises(ValueError):
        parse_request(_request(timeout="9999"))
    with pytest.raises(ValueError):
        parse_request(_request(timeout="300001"))
    with pytest.raises(ValueError):
        parse_request(_request(challenge="short"))
    with pytest.raises(ValueError):
        parse_request(_request(userVerification="always"))
    with pytest.raises(ValueError):
        parse_request(_request(transports="internal,internal"))
    with pytest.raises(ValueError):
        parse_request(REQUEST.replace("timeout=60000", "timeout=60000\nextra=1"))
    entries = parse_allow_list(ALLOW)
    assert [entry["id"] for entry in entries] == ["cred-a1", "cred-b2"]
    assert check_rp_id(entries[0], request)["state"] == "ok"
    assert check_rp_id(dict(entries[0], rpId="evil-example.org"), request)["reason"] == (
        "rp_id_mismatch"
    )


def test_allow_list_shape_and_algorithms() -> None:
    entries = parse_allow_list(ALLOW)
    assert entries[0]["rk"] is True
    assert entries[1]["rk"] is False
    assert entries[1]["alg"] == -257
    with pytest.raises(ValueError):
        parse_allow_list(_entry(id="CRED-A1"))
    with pytest.raises(ValueError):
        parse_allow_list(_entry(uv="yes"))
    with pytest.raises(ValueError):
        parse_allow_list(_entry(alg="ES256"))
    with pytest.raises(ValueError):
        parse_allow_list(_entry(rpId="-bad-"))
    with pytest.raises(ValueError):
        parse_allow_list(_entry() + _entry())
    with pytest.raises(ValueError):
        parse_allow_list(_entry().replace("be=0", "be=0;extra=1"))
    request = parse_request(REQUEST)
    unsupported = parse_allow_list(_entry(alg="-999"))
    assert filter_credentials(unsupported, request)["reason"] == "no_credentials"


def test_filter_by_relying_party_algorithm_and_transport() -> None:
    request = parse_request(REQUEST)
    entries = parse_allow_list(ALLOW)
    kept = filter_credentials(entries, request)
    assert [entry["id"] for entry in kept["entries"]] == ["cred-a1", "cred-b2"]
    foreign = parse_allow_list(_entry(rpId="evil-example.org"))
    assert filter_credentials(foreign, request)["reason"] == "no_credentials"
    wired = parse_allow_list(_entry(transports="usb"))
    assert filter_credentials(wired, request)["reason"] == "no_credentials"
    weak = parse_allow_list(_entry(alg="-999"))
    assert filter_credentials(weak, request)["reason"] == "no_credentials"
    subdomain = parse_allow_list(_entry(rpId="login.example.org"))
    assert filter_credentials(subdomain, request)["state"] == "ok"


def test_scoring_and_tie_break() -> None:
    request = parse_request(REQUEST)
    entries = parse_allow_list(ALLOW)
    assert score_credential(entries[0], request) == 18
    assert score_credential(entries[1], request) == 16
    picked = select_credential(entries, request)
    assert picked["credential"]["id"] == "cred-a1"
    assert picked["scores"] == (("cred-a1", 18), ("cred-b2", 16))
    tied = parse_allow_list(
        "id=cred-b2;rpId=example.org;transports=usb;alg=-7;uv=1;rk=0;up=1;be=0;bs=0\n"
        "id=cred-a1;rpId=example.org;transports=usb;alg=-7;uv=1;rk=0;up=1;be=0;bs=0\n"
    )
    assert select_credential(tied, request)["credential"]["id"] == "cred-a1"
    discouraged = parse_request(_request(userVerification="discouraged"))
    mixed = parse_allow_list(
        "id=cred-z9;rpId=example.org;transports=usb;alg=-7;uv=1;rk=0;up=1;be=0;bs=0\n"
        "id=cred-b2;rpId=example.org;transports=usb;alg=-7;uv=0;rk=0;up=1;be=0;bs=0\n"
    )
    assert select_credential(mixed, discouraged)["credential"]["id"] == "cred-b2"


def test_full_walk_flags_and_rollback() -> None:
    accepted = run_selection(REQUEST, ALLOW)
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "policy"
    assert accepted["stages"] == list(STAGES)
    assert accepted["credential"] == "cred-a1"
    assert accepted["rpId"] == "example.org"
    quiet = _entry(id="cred-a1", rk="0", up="0")
    assert run_selection(REQUEST, quiet)["reason"] == "user_presence_missing"
    unverified = _entry(id="cred-a1", rk="0", uv="0")
    rejected = run_selection(REQUEST, unverified)
    assert rejected["stage"] == "policy"
    assert rejected["reason"] == "user_verification_missing"
    assert rejected["credential"] == ""
    assert rejected["rpId"] == ""
    assert rejected["scores"] == ()
    assert check_flags(dict(parse_allow_list(ALLOW)[0], bs=True, be=False), parse_request(REQUEST))[
        "reason"
    ] == "backup_state_inconsistent"
    resident = run_selection(_request(residentKey="required"), _entry(rk="0"))
    assert resident["reason"] == "resident_key_missing"