import pytest


@pytest.fixture(autouse=True)
def _isolated_usage_log(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("COLDMEMORY_USAGE_LOG", str(tmp_path_factory.mktemp("usage-log") / "usage.jsonl"))
