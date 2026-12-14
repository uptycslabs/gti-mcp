"""Tests for the Uptycs fork extensions (gti_mcp/uptycs_ext.py).

These guard the hook into upstream code: if an upstream sync renames what
uptycs_ext relies on, these fail instead of the header silently disappearing.
"""
import subprocess
import sys

import mcp
import pytest
import vt

from gti_mcp import tools
from gti_mcp import uptycs_ext
from gti_mcp.server import server

from mcp.shared.memory import (
    create_connected_server_and_client_session as client_session,
)


def test_server_factory_is_wrapped():
  # conftest patches gti_mcp.server.vt_client_factory for the whole session,
  # so check a clean import in a subprocess.
  code = (
      "import gti_mcp.server as s\n"
      "assert getattr(s.vt_client_factory, 'uptycs_wrapped', False)\n"
      "c = s.vt_client_factory(None)\n"
      "assert c._user_headers == {'x-tool': 'uptycs:prod'}, c._user_headers\n"
  )
  subprocess.run(
      [sys.executable, "-c", code],
      check=True,
      env={"VT_APIKEY": "dummy_api_key", "PATH": ""},
  )


def test_install_is_idempotent():
  namespace = {"vt_client_factory": lambda ctx: vt.Client("k")}
  uptycs_ext.install(namespace)
  wrapped = namespace["vt_client_factory"]
  uptycs_ext.install(namespace)
  assert namespace["vt_client_factory"] is wrapped


def test_install_fails_loudly_without_factory():
  with pytest.raises(RuntimeError):
    uptycs_ext.install({})


def test_existing_user_headers_are_kept():
  client = uptycs_ext.add_tool_headers(vt.Client("k", headers={"a": "b"}))
  assert client._user_headers == {"a": "b", "x-tool": "uptycs:prod"}


@pytest.mark.asyncio(loop_scope="session")
async def test_x_tool_header_is_sent(make_httpserver_ipv4):
  make_httpserver_ipv4.expect_request(
      "/api/v3/files/abc",
      method="GET",
      headers={"X-Apikey": "dummy_api_key", "x-tool": "uptycs:prod"},
  ).respond_with_json({"data": {"id": "abc", "type": "file", "attributes": {}}})

  factory = uptycs_ext.wrap_vt_client_factory(
      lambda ctx: vt.Client(
          "dummy_api_key",
          host=f"http://{make_httpserver_ipv4.host}:{make_httpserver_ipv4.port}",
      )
  )
  client = factory(None)
  try:
    obj = await client.get_object_async("/files/abc")
  finally:
    await client.close_async()
  assert obj.id == "abc"
  make_httpserver_ipv4.check_assertions()


def _obj(obj_id, obj_type):
  return {"data": {"id": obj_id, "type": obj_type, "attributes": {}}}


@pytest.mark.asyncio(loop_scope="session")
@pytest.mark.parametrize(
    argnames=[
        "tool_name", "tool_arguments", "vt_endpoint", "vt_request_params",
        "vt_object_response",
    ],
    argvalues=[
        (
            "get_file_report",
            {"hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"},
            "/api/v3/files/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            {
                "exclude_attributes": "last_analysis_results",
                "relationships": ",".join(tools.FILE_KEY_RELATIONSHIPS),
            },
            _obj("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "file"),
        ),
        (
            "get_file_behavior_report",
            {"file_behaviour_id": "abc_VirusTotal Jujubox"},
            "/api/v3/file_behaviours/abc_VirusTotal Jujubox",
            {
                "relationships": ",".join([
                    "contacted_domains",
                    "contacted_ips",
                    "contacted_urls",
                    "dropped_files",
                    "embedded_domains",
                    "embedded_ips",
                    "embedded_urls",
                    "associations",
                ]),
            },
            _obj("abc_VirusTotal Jujubox", "file_behaviour"),
        ),
        (
            "get_domain_report",
            {"domain": "theevil.com"},
            "/api/v3/domains/theevil.com",
            {
                "exclude_attributes": "last_analysis_results",
                "relationships": ",".join(tools.DOMAIN_KEY_RELATIONSHIPS),
            },
            _obj("theevil.com", "domain"),
        ),
        (
            "get_ip_address_report",
            {"ip_address": "8.8.8.8"},
            "/api/v3/ip_addresses/8.8.8.8",
            {
                "exclude_attributes": "last_analysis_results",
                "relationships": ",".join(tools.IP_KEY_RELATIONSHIPS),
            },
            _obj("8.8.8.8", "ip_address"),
        ),
        (
            "get_url_report",
            {"url": "http://theevil.com/"},
            "/api/v3/urls/aHR0cDovL3RoZWV2aWwuY29tLw",
            {
                "exclude_attributes": "last_analysis_results",
                "relationships": ",".join(tools.URL_KEY_RELATIONSHIPS),
            },
            _obj("970281e76715a46d571ac5bbcef540145f54e1a112751ccf616df2b3c6fe9de4", "url"),
        ),
        (
            "get_collection_report",
            {"id": "collection_id"},
            "/api/v3/collections/collection_id",
            {
                "exclude_attributes": tools.COLLECTION_EXCLUDED_ATTRS,
                "relationships": ",".join(tools.COLLECTION_KEY_RELATIONSHIPS),
            },
            _obj("collection_id", "collection"),
        ),
    ],
    indirect=["vt_endpoint", "vt_request_params", "vt_object_response"],
)
@pytest.mark.usefixtures("vt_get_object_with_params_mock")
async def test_get_reports_send_expected_query_params(tool_name, tool_arguments):
  """Report tools request the expected relationships / excluded attributes."""
  async with client_session(server._mcp_server) as client:
    result = await client.call_tool(tool_name, arguments=tool_arguments)
  assert isinstance(result, mcp.types.CallToolResult)
  assert result.isError is False, result.content[0].text
