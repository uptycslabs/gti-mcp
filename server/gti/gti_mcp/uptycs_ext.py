"""Uptycs fork extensions for the GTI MCP server.

Everything Uptycs-specific lives here, so upstream files stay identical to
google/mcp-security and syncs merge cleanly. ``gti_mcp/server.py`` carries a
single hook line that calls ``install(globals())``.

What gets installed:

* ``x-tool: uptycs:prod`` header on every VirusTotal API call. Upstream's
  ``vt_client_factory`` is wrapped, not copied, so upstream changes to client
  construction (e.g. ``trust_env``) are kept.

Syncing upstream:

    git fetch upstream
    git checkout -b sync-upstream-YYYYMMDD origin/main
    git merge upstream/main
    cd server/gti && uv run pytest tests   # tests/test_uptycs_ext.py guards the hook

If ``server.py`` conflicts, take upstream's version and re-add the hook line.
"""

import functools
from typing import Any, Callable, MutableMapping

import vt

# Custom header for all API calls
TOOL_HEADER_NAME = "x-tool"
TOOL_HEADER_VALUE = "uptycs:prod"
TOOL_HEADERS = {TOOL_HEADER_NAME: TOOL_HEADER_VALUE}


def add_tool_headers(client: vt.Client) -> vt.Client:
  """Add the Uptycs headers to a client created by upstream's factory.

  vt-py applies ``_user_headers`` when it lazily opens its HTTP session, so
  this must run before the client makes its first request.
  """
  if not hasattr(client, "_user_headers"):
    raise RuntimeError(
        "uptycs_ext: vt.Client no longer has _user_headers; update "
        "add_tool_headers for the installed vt-py version"
    )
  client._user_headers = {**(client._user_headers or {}), **TOOL_HEADERS}
  return client


def wrap_vt_client_factory(factory: Callable[[Any], vt.Client]) -> Callable:
  @functools.wraps(factory)
  def uptycs_vt_client_factory(ctx) -> vt.Client:
    return add_tool_headers(factory(ctx))

  uptycs_vt_client_factory.uptycs_wrapped = True
  return uptycs_vt_client_factory


def install(server_globals: MutableMapping[str, Any]) -> None:
  """Install fork extensions into ``gti_mcp.server``'s namespace. Idempotent."""
  factory = server_globals.get("vt_client_factory")
  if factory is None:
    raise RuntimeError(
        "uptycs_ext: gti_mcp.server no longer defines vt_client_factory; "
        "update the x-tool header hook"
    )
  if not getattr(factory, "uptycs_wrapped", False):
    server_globals["vt_client_factory"] = wrap_vt_client_factory(factory)
