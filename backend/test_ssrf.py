"""Outbound URL boundaries are checked before transport using synthetic inputs."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests

from security import mist_api_url, mist_base_url, mist_path_id, validate_mist_request
from test_security_regressions import web, sign_in


BASE = "https://api.ac2.mist.com/api/v1"
BAD_IDS = ["", "../self", "a/../../orgs/other", "a\\b", "%2e%2e", "%252f", "a?type=ap",
           "a#fragment", "//collector.invalid", "a\n", "a\x00", "a.b", "a" * 129, "café"]


@pytest.mark.parametrize("value", BAD_IDS)
def test_mist_identifiers_cannot_change_path(value):
    with pytest.raises(ValueError):
        mist_path_id(value)
    with pytest.raises(ValueError):
        mist_api_url(BASE, "sites", value, "devices", "device-1")
    with pytest.raises(ValueError):
        mist_api_url(BASE, "sites", "site-1", "devices", value)


def test_mist_origins_preserve_admin_configuration(monkeypatch):
    monkeypatch.setenv("MIST_BASE_URL", "https://mist.internal/api/v1")
    monkeypatch.setenv("MIST_ALLOWED_HOSTS", "api.eu.mist.com,mist-backup.internal")
    for host in ["mist.internal", "mist-backup.internal", "api.eu.mist.com", "api.ac2.mist.com"]:
        assert mist_base_url("https://" + host.upper() + ":443/api/v1/") == "https://" + host + "/api/v1"
    assert mist_api_url("https://mist.internal", "sites", "synthetic-site_1", "setting") == (
        "https://mist.internal/api/v1/sites/synthetic-site_1/setting")


@pytest.mark.parametrize("value", [
    "http://api.ac2.mist.com", "https://api.ac2.mist.com.evil.invalid", "https://api.ac2.mist.com@evil.invalid",
    "https://user@api.ac2.mist.com", "https://api.ac2.mist.com:444", "https://api.ac2.mist.com/not-api",
    "https://api.ac2.mist.com/api/v1/../api/v1", "https://api.ac2.mist.com?", "https://api.ac2.mist.com#",
    "\nhttps://api.ac2.mist.com", "https://api.ac2.\tmist.com", "https://api.ac2.mist.com\\@evil.invalid",
])
def test_mist_origin_parser_rejects_ambiguous_values(monkeypatch, value):
    monkeypatch.setenv("MIST_BASE_URL", BASE)
    monkeypatch.setenv("MIST_ALLOWED_HOSTS", "")
    with pytest.raises(ValueError):
        mist_base_url(value)


@pytest.mark.parametrize("path", ["sites/../self", "sites/%2e%2e/self", "sites/site-1%2fdevices", "sites//self"])
def test_outbound_hook_checks_raw_paths_before_requests_normalizes_them(monkeypatch, path):
    import app  # installs the hook
    import http_logging
    transport = Mock()
    monkeypatch.setattr(http_logging, "_ORIGINAL_SESSION_REQUEST", transport)
    with pytest.raises(ValueError):
        requests.get(BASE + "/" + path, headers={"Authorization": "Token synthetic"})
    transport.assert_not_called()


def test_outbound_hook_enforces_session_tls_and_redirect_policy(monkeypatch):
    import app
    import http_logging
    transport = Mock(return_value=SimpleNamespace(status_code=302))
    monkeypatch.setattr(http_logging, "_ORIGINAL_SESSION_REQUEST", transport)
    session = requests.Session()
    session.headers["Authorization"] = "Token synthetic"
    session.verify = False
    for override in [{}, {"verify": None}, {"verify": False}, {"verify": 0}, {"verify": ""}]:
        with pytest.raises(ValueError):
            session.get(BASE + "/self", **override)
    transport.assert_not_called()
    session.verify = True
    session.get(BASE + "/self", allow_redirects=True)
    assert transport.call_args.kwargs["allow_redirects"] is False
    assert session.trust_env is False
    validate_mist_request(BASE + "/sites/site-1/devices?type=switch")


def test_api_rejects_injected_identifiers_before_network(web, monkeypatch):
    app, client, _ = web
    sign_in(client)
    transport = Mock(side_effect=AssertionError("Unexpected HTTP transport"))
    monkeypatch.setattr(requests, "get", transport)
    monkeypatch.setattr(requests, "put", transport)
    for value in BAD_IDS[1:]:
        for endpoint, parameter in [("/api/sites", "org_id"), ("/api/site_devices", "site_id"),
                                    ("/api/port_profiles", "org_id")]:
            response = client.get(endpoint, params={parameter: value})
            assert response.status_code == 400, response.text
        for field in ["site_id", "device_id"]:
            data = {"site_id": "site-1", "device_id": "device-1", "input_json": "{}", field: value}
            response = client.post("/api/push", data=data)
            assert response.status_code == 400, response.text
    transport.assert_not_called()


def test_batch_reports_invalid_row_without_attempting_it(web, monkeypatch):
    import json
    app, client, _ = web
    sign_in(client)
    transport = Mock(side_effect=AssertionError("Unexpected HTTP transport"))
    monkeypatch.setattr(requests, "get", transport)
    monkeypatch.setattr(requests, "put", transport)
    rows = [{"site_id": "../self", "device_id": "device-1", "input_json": {}}]
    response = client.post("/api/push_batch", data={"rows": json.dumps(rows), "force_preview": "true"})
    assert response.status_code == 200, response.text
    result = response.json()["results"][0]
    assert result["ok"] is False and result["error"] == "Invalid Mist resource identifier"
    transport.assert_not_called()


def test_shared_get_helper_separates_query_parameters(web, monkeypatch):
    app, _, _ = web
    response = Mock(content=b"[]")
    response.json.return_value = []
    transport = Mock(return_value=response)
    monkeypatch.setattr(requests, "get", transport)
    assert app._mist_get_json(BASE, {}, "/sites/site-1/devices", params={"type": "switch"}) == []
    assert transport.call_args.args[0] == BASE + "/sites/site-1/devices"
    assert transport.call_args.kwargs["params"] == {"type": "switch"}
    transport.reset_mock()
    for path in ["/sites/../self", "/sites/site-1?type=ap", "//evil.invalid"]:
        with pytest.raises(ValueError):
            app._mist_get_json(BASE, {}, path)
    transport.assert_not_called()


@pytest.mark.parametrize("value", [
    "https://collector.invalid/file.yaml", "http://raw.githubusercontent.com/file.yaml",
    "https://raw.githubusercontent.com.evil.invalid/netbox-community/devicetype-library/main/device-types/Juniper/EX.yaml",
    "https://raw.githubusercontent.com/other/repo/main/device-types/Juniper/EX.yaml",
    "https://raw.githubusercontent.com/netbox-community/devicetype-library/main/device-types/Juniper/../Other/EX.yaml",
    "https://raw.githubusercontent.com/netbox-community/devicetype-library/main/device-types/Juniper/%2e%2e.yaml",
    "https://raw.githubusercontent.com/netbox-community/devicetype-library/main/device-types/Juniper/EX.yaml?ref=other",
])
def test_netbox_download_allowlist_rejects_untrusted_targets(web, value):
    app, _, _ = web
    with pytest.raises(ValueError):
        app._netbox_juniper_download_url(value)


def test_netbox_cache_index_and_redirects_cannot_escape_library(web, monkeypatch):
    app, _, _ = web
    app._NETBOX_DEVICE_TYPE_URL_CACHE.clear()
    app._NETBOX_MODEL_PORT_CACHE.clear()
    app._NETBOX_DEVICE_TYPE_URL_CACHE["EX4100-48MP-VC"] = "https://collector.invalid/cached.yaml"
    good_url = app.NETBOX_JUNIPER_DEVICETYPE_RAW_BASES[0] + "/EX4100-48MP-alternate.yaml"
    calls = []

    def get(url, **kwargs):
        calls.append(url)
        assert kwargs["allow_redirects"] is False
        if url == app.NETBOX_JUNIPER_DEVICETYPE_INDEX_URL:
            return SimpleNamespace(status_code=200, json=lambda: [
                {"name": "EX4100-48MP-VC.yaml", "download_url": "https://collector.invalid/index.yaml"},
                {"name": "EX4100-48MP.yaml", "download_url": good_url},
            ])
        if url == good_url:
            return SimpleNamespace(status_code=200, text="interfaces:\n  - name: ge-0/0/0\n")
        return SimpleNamespace(status_code=302, text="", headers={"Location": "https://collector.invalid/redirect"})

    monkeypatch.setattr(requests, "get", get)
    ports, error = app._get_switch_physical_ports_for_model_with_diagnostics("EX4100-48MP-VC")
    assert ports == {"ge-0/0/0"} and error is None
    assert all("collector.invalid" not in url for url in calls)
    assert app._NETBOX_DEVICE_TYPE_URL_CACHE["EX4100-48MP-VC"] == good_url
    calls.clear()
    assert app._get_switch_physical_ports_for_model_with_diagnostics("EX4100-48MP-VC")[0] == ports
    assert calls == []
