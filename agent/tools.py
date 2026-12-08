"""Discover and call the SOC tools over MCP stdio."""

import os
import sys
from collections.abc import AsyncIterator, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from importlib.util import find_spec
from pathlib import Path
from typing import Literal

from mcp import Client, StdioServerParameters
from mcp.types import Tool

RESPOND_SERVER = "mcp_servers.soc_respond"
DEFAULT_SERVERS = ("mcp_servers.soc_investigate", RESPOND_SERVER)


@dataclass(frozen=True)
class ToolStep:
    name: str
    arguments: dict | str
    result: object
    is_error: bool = False
    cached: bool = False
    outcome: Literal["budget_rejected"] | None = None


@dataclass(frozen=True)
class RegisteredTool:
    client: Client
    tool: Tool

    @property
    def definition(self) -> dict:
        parameters = self.tool.input_schema.copy()
        parameters.pop("$schema", None)
        return {
            "type": "function",
            "function": {
                "name": self.tool.name,
                "description": (self.tool.description or "").strip(),
                "parameters": parameters,
            },
        }

    async def call(self, arguments: dict) -> ToolStep:
        result = await self.client.call_tool(self.tool.name, arguments)
        content = result.structured_content
        if content is None:
            content = [item.model_dump(mode="json") for item in result.content]
        return ToolStep(self.tool.name, arguments, content, is_error=result.is_error)


@asynccontextmanager
async def connect_tools(
    servers: Sequence[str], db_path: Path, proposal_db_path: Path
) -> AsyncIterator[dict[str, RegisteredTool]]:
    tools = {}
    database_env = {
        "SOC_DB_PATH": os.fspath(db_path),
        "SOC_PROPOSAL_DB_PATH": os.fspath(proposal_db_path),
    }
    stack = AsyncExitStack()
    try:
        for module in servers:
            if module == RESPOND_SERVER and find_spec(module) is None:
                continue
            server = StdioServerParameters(
                command=sys.executable,
                args=["-m", module],
                env=database_env,
            )
            client = await stack.enter_async_context(Client(server, read_timeout_seconds=10))
            cursor = None
            while True:
                page = await client.list_tools(cursor=cursor)
                for tool in page.tools:
                    if tool.name in tools:
                        raise ValueError(f"Duplicate MCP tool name: {tool.name}")
                    tools[tool.name] = RegisteredTool(client, tool)
                cursor = page.next_cursor
                if cursor is None:
                    break
        yield tools
    finally:
        # Close the transports without wrapping investigation failures in task groups.
        await stack.aclose()
