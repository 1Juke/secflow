import asyncio

import pytest

from mcp_server import server


def test_three_tools_registered():
    names = {tool.name for tool in asyncio.run(server.mcp.list_tools())}
    assert names == {"scan_headers", "check_access_control", "read_result"}


def test_read_result_missing_id():
    with pytest.raises(ValueError):
        server.read_result("does-not-exist")
