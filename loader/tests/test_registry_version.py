from unittest.mock import patch

from cold_cartridge import __version__, registry


def test_registry_user_agent_tracks_loader_version():
    target = registry._RemoteTarget("a.example", 443, "/catalog.json", ("unused",))
    with patch.object(registry, "_PinnedHTTPSConnection") as connection:
        registry._request_pinned(target)
    headers = connection.return_value.request.call_args.kwargs["headers"]
    assert headers["User-Agent"] == f"cold-loader/{__version__}"
