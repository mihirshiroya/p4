from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from sqlalchemy.exc import OperationalError

import stream


def test_invalid_record_requires_dead_letter_ack():
    producer = Mock()
    record = SimpleNamespace(topic="flows", partition=1, offset=3, value=b"bad")
    assert stream.handle(record, producer) == "invalid"
    producer.send.assert_called_once_with("flows.invalid", b"flows:1:3:ValidationError")
    producer.send.return_value.get.side_effect = TimeoutError
    with pytest.raises(TimeoutError):
        stream.handle(record, producer)


def test_database_outage_propagates_after_retries(monkeypatch):
    process = Mock(side_effect=OperationalError(None, None, Exception()))
    monkeypatch.setattr(stream, "process", process)
    monkeypatch.setattr(stream.time, "sleep", Mock())
    record = SimpleNamespace(value=stream.demo()[0].model_dump_json().encode())
    with pytest.raises(OperationalError):
        stream.handle(record, Mock())
    assert process.call_count == 3
