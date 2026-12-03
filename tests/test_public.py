"""Public smoke tests for IS-IS LSP authentication."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from isisauth import (
    auth_body,
    evaluate,
    lsp_remaining,
    lsp_step,
    normalize_sysid,
    parse_lsp,
    seq_newer,
    verify_digest,
)

KEY = "isis-key-1"
CTX = {"key": KEY, "elapsed": 100, "current_seq": 50,
       "state": "unknown", "event": "accept"}


def body(sysid="0000.0000.0001", seq=100, remaining=900, overload=False,
         auth="hmac-sha256"):
    return "|".join([sysid, str(seq), str(remaining), "1" if overload else "0", auth])


def digest_for(**kwargs):
    raw = body(**kwargs).encode("utf-8")
    return hmac.new(KEY.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def lsp(sysid="0000.0000.0001", seq=100, remaining=900, overload=False,
        auth="hmac-sha256", digest=None, tail=""):
    text = "; ".join([
        "sysid=" + sysid,
        "seq=" + str(seq),
        "remaining=" + str(remaining),
        "overload=" + ("true" if overload else "false"),
        "auth=" + auth,
    ])
    if digest is None:
        digest = digest_for(sysid=sysid, seq=seq, remaining=remaining,
                            overload=overload, auth=auth)
    return text + "; digest=" + digest + tail


def test_system_id_and_record_shape() -> None:
    assert normalize_sysid("0000.0000.0001") == "0000.0000.0001"
    assert normalize_sysid("000000000001") == "0000.0000.0001"
    assert normalize_sysid("000A.0000.0001") == "000a.0000.0001"
    for bad in ("00000.000.0001", "0000000000001", "0000.0000.000",
                "0000.0000.zzzz", "0000-0000-0001", ""):
        with pytest.raises(ValueError):
            normalize_sysid(bad)
    record = parse_lsp(lsp())
    assert (record["seq"], record["remaining"], record["overload"]) == (100, 900, False)
    assert record["auth"] == "hmac-sha256"
    with pytest.raises(ValueError):
        parse_lsp(lsp() + "; seq=101")
    with pytest.raises(ValueError):
        parse_lsp(lsp(auth="hmac-sha1"))
    with pytest.raises(ValueError):
        parse_lsp(lsp().replace("overload=false", "overload=no"))
    with pytest.raises(ValueError):
        parse_lsp(lsp(seq="0100"))
    with pytest.raises(ValueError):
        parse_lsp(lsp(remaining=70000))


def test_digest_covers_overload_bit() -> None:
    record = parse_lsp(lsp())
    assert verify_digest(record, KEY) is True
    assert verify_digest(record, KEY, record["digest"].upper()) is True
    assert verify_digest(dict(record, overload=True), KEY) is False
    assert verify_digest(dict(record, seq=101), KEY) is False
    assert verify_digest(dict(record, remaining=899), KEY) is False
    assert verify_digest(record, "other-key") is False
    assert len(auth_body(record)) > 0
    with pytest.raises(ValueError):
        verify_digest(record, "")


def test_digest_is_compared_whole() -> None:
    record = parse_lsp(lsp())
    expected = hmac.new(KEY.encode("utf-8"), auth_body(record), hashlib.sha256).hexdigest()
    assert verify_digest(record, KEY, expected) is True
    assert verify_digest(record, KEY, expected[:32] + "f" * 32) is False
    assert verify_digest(record, KEY, expected[:63]) is False
    assert verify_digest(record, KEY, "0" * 64) is False


def test_lifetime_and_sequence_order() -> None:
    assert lsp_remaining(900, 100) == 800
    assert lsp_remaining(900, 900) == 0
    assert lsp_remaining(1, 0) == 1
    with pytest.raises(ValueError):
        lsp_remaining(900, 901)
    with pytest.raises(ValueError):
        lsp_remaining(70000, 1)
    with pytest.raises(ValueError):
        lsp_remaining(900, -1)
    assert seq_newer(50, 51) is True
    assert seq_newer(50, 50) is False
    assert seq_newer(50, 49) is False
    assert seq_newer(1, 0x80000001) is False
    with pytest.raises(ValueError):
        seq_newer(50, 0)


def test_state_machine_and_pipeline() -> None:
    assert lsp_step("unknown", "accept") == "authenticated"
    assert lsp_step("unknown", "reject") == "rejected"
    assert lsp_step("authenticated", "purge") == "purged"
    assert lsp_step("rejected", "reload") == "unknown"
    with pytest.raises(ValueError):
        lsp_step("purged", "reload")
    with pytest.raises(ValueError):
        lsp_step("rejected", "purge")
    out = evaluate(lsp(), CTX)
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "sysid": "0000.0000.0001",
        "seq": 100,
        "remaining": 800,
        "digest_ok": True,
        "state": "authenticated",
    }