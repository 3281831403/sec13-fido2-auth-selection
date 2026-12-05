"""FIDO2 assertion credential selection.

A selection request carries the relying party identifier, a challenge, the
user verification and resident key policies, the transports the client accepts
and a timeout.  The allow list holds up to six credentials, each with an
identifier, a relying party identifier, transports, a COSE algorithm and the
registration and assertion flags.  Filtering keeps credentials whose relying
party matches exactly or as a parent domain, whose algorithm is supported and
whose transports intersect the accepted set.  Scoring adds a verification bonus
only when the policy requires verification, a transport rank and a resident key
point; ties resolve to the smallest identifier.  A selection walks request,
allow, filter, score and policy.
"""

from __future__ import annotations

import re

ERROR = "invalid assertion request"
STAGES = ("request", "allow", "filter", "score", "policy")
ALGS = (-7, -257)
VERIFICATION = ("required", "preferred", "discouraged")
RESIDENT = ("required", "preferred", "discouraged")
TRANSPORTS = ("internal", "hybrid", "usb", "nfc")
MAX_ENTRIES = 6
MIN_TIMEOUT = 10000
MAX_TIMEOUT = 300000
CHALLENGE_PATTERN = re.compile(r"[A-Za-z0-9_-]{20,64}")
CREDENTIAL_PATTERN = re.compile(r"cred-[a-z0-9]{2,12}")
HOST_PATTERN = re.compile(r"[a-z0-9][a-z0-9.-]{2,63}")
REQUEST_KEYS = ("rpId", "challenge", "userVerification", "residentKey", "transports", "timeout")
ENTRY_KEYS = ("id", "rpId", "transports", "alg", "uv", "rk", "up", "be", "bs")


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _flag(value):
    text = _text(value, 1)
    if text not in ("0", "1"):
        raise ValueError(ERROR)
    return text == "1"


def _transport_list(value):
    text = _text(value, 40)
    parts = text.split(",")
    if not 1 <= len(parts) <= 4:
        raise ValueError(ERROR)
    seen = []
    for part in parts:
        if part not in TRANSPORTS:
            raise ValueError(ERROR)
        if part in seen:
            raise ValueError(ERROR)
        seen.append(part)
    return tuple(seen)


def parse_request(text):
    """Read one selection request."""
    lines = _text(text, 4000).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    fields = {}
    for line in lines:
        if not line or line != line.strip() or "=" not in line:
            raise ValueError(ERROR)
        key, _, value = line.partition("=")
        if key not in REQUEST_KEYS or key in fields:
            raise ValueError(ERROR)
        fields[key] = value
    if set(fields) != set(REQUEST_KEYS):
        raise ValueError(ERROR)
    if not HOST_PATTERN.fullmatch(fields["rpId"]):
        raise ValueError(ERROR)
    if not CHALLENGE_PATTERN.fullmatch(fields["challenge"]):
        raise ValueError(ERROR)
    if fields["userVerification"] not in VERIFICATION:
        raise ValueError(ERROR)
    if fields["residentKey"] not in RESIDENT:
        raise ValueError(ERROR)
    if not fields["timeout"].isdigit() or not MIN_TIMEOUT <= int(fields["timeout"]) <= MAX_TIMEOUT:
        raise ValueError(ERROR)
    return {
        "rpId": fields["rpId"],
        "challenge": fields["challenge"],
        "userVerification": fields["userVerification"],
        "residentKey": fields["residentKey"],
        "transports": _transport_list(fields["transports"]),
        "timeout": int(fields["timeout"]),
    }


def parse_allow_list(text):
    """Read the allow list into a tuple of credential dictionaries."""
    lines = _text(text, 8000).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    entries = []
    for line in lines:
        if not line or line != line.strip():
            raise ValueError(ERROR)
        fields = {}
        for segment in line.split(";"):
            if "=" not in segment:
                raise ValueError(ERROR)
            key, _, value = segment.partition("=")
            if key not in ENTRY_KEYS or key in fields:
                raise ValueError(ERROR)
            fields[key] = value
        if set(fields) != set(ENTRY_KEYS):
            raise ValueError(ERROR)
        if not CREDENTIAL_PATTERN.fullmatch(fields["id"]):
            raise ValueError(ERROR)
        if not HOST_PATTERN.fullmatch(fields["rpId"]):
            raise ValueError(ERROR)
        try:
            algorithm = int(fields["alg"])
        except ValueError as exc:
            raise ValueError(ERROR) from exc
        entries.append({
            "id": fields["id"],
            "rpId": fields["rpId"],
            "transports": _transport_list(fields["transports"]),
            "alg": algorithm,
            "uv": _flag(fields["uv"]),
            "rk": _flag(fields["rk"]),
            "up": _flag(fields["up"]),
            "be": _flag(fields["be"]),
            "bs": _flag(fields["bs"]),
        })
    if not 1 <= len(entries) <= MAX_ENTRIES:
        raise ValueError(ERROR)
    if len({entry["id"] for entry in entries}) != len(entries):
        raise ValueError(ERROR)
    return tuple(entries)


def check_rp_id(entry, request):
    """Tie one credential to the requesting relying party.

    The credential rpId must be exactly the request rpId or a strict
    subdomain of it (the request rpId is the parent domain).  The dot
    boundary is mandatory: ``evil-example.org`` must not match
    ``example.org`` through a raw suffix, and the reverse suffix
    orientation is never accepted either.
    """
    result = {"state": "rejected", "reason": ""}
    host = str(entry.get("rpId", ""))
    wanted = request["rpId"]
    if host == wanted or host.endswith("." + wanted):
        result["state"] = "ok"
        return result
    result["reason"] = "rp_id_mismatch"
    return result


def filter_credentials(entries, request):
    """Keep the credentials eligible for this request."""
    result = {"state": "rejected", "reason": "", "entries": ()}
    if not isinstance(entries, (list, tuple)):
        result["reason"] = "malformed_entries"
        return result
    accepted = set(request["transports"])
    kept = []
    for entry in entries:
        if check_rp_id(entry, request)["state"] != "ok":
            continue
        if entry.get("alg") not in ALGS:
            continue
        if not (set(entry.get("transports", ())) & accepted):
            continue
        kept.append(entry)
    if not kept:
        result["reason"] = "no_credentials"
        return result
    result.update(state="ok", entries=tuple(kept))
    return result


def score_credential(entry, request):
    """Rank one credential for this request.

    Base score is 10.  The three verification points are awarded only when
    the request policy is ``required`` and the credential carries the user
    verified flag.  Transport points follow the canonical priority order
    internal (4), hybrid (3), wired/usb (2), near-field/nfc (1), taking the
    best transport the credential offers; a resident key adds one point.
    """
    score = 10
    if request.get("userVerification") == "required" and entry.get("uv"):
        score += 3
    rank = 0
    for position, transport in enumerate(TRANSPORTS):
        if transport in entry.get("transports", ()):
            rank = len(TRANSPORTS) - position
            break
    score += rank
    if entry.get("rk"):
        score += 1
    return score


def select_credential(entries, request):
    """Pick the highest scoring credential, smallest identifier on a tie."""
    result = {"state": "rejected", "reason": "", "credential": None, "score": 0, "scores": ()}
    if not entries:
        result["reason"] = "no_credentials"
        return result
    scored = [(entry, score_credential(entry, request)) for entry in entries]
    top = max(value for _, value in scored)
    winners = [entry for entry, value in scored if value == top]
    # Identifier grammar is ASCII, so byte order matches the encoded key;
    # min() over all winners makes the result independent of input order.
    chosen = min(winners, key=lambda entry: entry["id"].encode("ascii"))
    result.update(
        state="ok",
        credential=chosen,
        score=top,
        scores=tuple((entry["id"], value) for entry, value in scored),
    )
    return result


def check_flags(entry, request):
    """Apply the assertion flag policy to one credential.

    User presence is always required; a required user-verification policy
    additionally demands the uv flag; a backed-up flag may only be set when
    the backup-eligible flag is set.
    """
    result = {"state": "rejected", "reason": ""}
    if not entry.get("up", False):
        result["reason"] = "user_presence_missing"
        return result
    if request.get("userVerification") == "required" and not entry.get("uv", False):
        result["reason"] = "user_verification_missing"
        return result
    if entry.get("bs", False) and not entry.get("be", False):
        result["reason"] = "backup_state_inconsistent"
        return result
    result["state"] = "ok"
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    index = STAGES.index(stage)
    # The rejection point is the endpoint of the trace: report the stage that
    # actually failed and the prefix of stages walked up to and including it.
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: index + 1])
    # Roll back every selected output so a rejected run cannot leak a
    # credential identifier, relying party or score table.
    result["credential"] = ""
    result["rpId"] = ""
    result["scores"] = ()
    return result


def run_selection(request_text, allow_text):
    """Walk request, allow, filter, score and policy."""
    result = {
        "state": "rejected",
        "stage": "request",
        "reason": "",
        "stages": [],
        "credential": "",
        "rpId": "",
        "scores": (),
    }
    try:
        request = parse_request(request_text)
    except (TypeError, ValueError):
        return _reject(result, "request", "malformed_request")
    try:
        entries = parse_allow_list(allow_text)
    except (TypeError, ValueError):
        return _reject(result, "allow", "malformed_allow_list")
    filtered = filter_credentials(entries, request)
    if filtered["state"] != "ok":
        return _reject(result, "filter", filtered["reason"])
    picked = select_credential(filtered["entries"], request)
    if picked["state"] != "ok":
        return _reject(result, "score", picked["reason"])
    flags = check_flags(picked["credential"], request)
    if flags["state"] != "ok":
        return _reject(result, "policy", flags["reason"])
    if request["residentKey"] == "required" and not picked["credential"]["rk"]:
        return _reject(result, "policy", "resident_key_missing")
    result.update(
        state="accepted",
        stage="policy",
        stages=list(STAGES),
        credential=picked["credential"]["id"],
        rpId=request["rpId"],
        scores=picked["scores"],
    )
    return result
