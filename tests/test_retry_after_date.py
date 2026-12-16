from datetime import datetime, timezone
from email.utils import format_datetime
from types import SimpleNamespace

from fuzzbucket.runtime.throttle import _retry_after_seconds


def test_retry_after_accepts_delta_seconds():
    assert _retry_after_seconds(SimpleNamespace(headers={"Retry-After": "12"})) == 12.0


def test_retry_after_accepts_http_date():
    future = datetime.fromtimestamp(__import__("time").time() + 30, timezone.utc)
    response = SimpleNamespace(headers={"Retry-After": format_datetime(future, usegmt=True)})
    delay = _retry_after_seconds(response)
    assert delay is not None and 0 <= delay <= 31


def test_retry_after_rejects_malformed_value():
    assert _retry_after_seconds(SimpleNamespace(headers={"Retry-After": "not-a-date"})) is None
