"""Small client program for testing the LogSentry FastMCP server."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastmcp import Client


SCRIPT_DIR = Path(__file__).resolve().parent
SERVER_PATH = SCRIPT_DIR / "security_server.py"
LOG_PATH = SCRIPT_DIR / "sample_auth.log"


def print_result(title: str, result: object) -> None:
    """Print a FastMCP tool result in a readable JSON format."""
    # FastMCP returns structured tool data through the result's ``data`` field.
    data = getattr(result, "data", result)
    print(f"\n--- {title} ---")
    print(json.dumps(data, indent=2, sort_keys=True))


async def main() -> None:
    """Start the server as a subprocess and call both security tools."""
    try:
        log_text = LOG_PATH.read_text(encoding="utf-8")

        # Passing a Python script path makes FastMCP start a separate stdio
        # server process.  It does not import or call the server in this process.
        async with Client(SERVER_PATH) as client:
            analysis_result = await client.call_tool(
                "analyze_auth_log", {"log_text": log_text}
            )
            print_result("Authentication Log Analysis", analysis_result)

            analysis_data = getattr(analysis_result, "data", None)
            if not isinstance(analysis_data, dict):
                raise RuntimeError("The analysis tool did not return structured data.")

            recommendations_result = await client.call_tool(
                "get_security_recommendations",
                {"analysis_results": analysis_data},
            )
            print_result("Security Recommendations", recommendations_result)
    except FileNotFoundError as error:
        print(f"Could not find a required file: {error}")
    except (OSError, RuntimeError) as error:
        print(f"Test could not be completed: {error}")
    except Exception as error:
        # Keep unexpected client or server errors visible without a traceback
        # for beginners running this script from a terminal.
        print(f"MCP connection or tool call failed: {error}")


if __name__ == "__main__":
    asyncio.run(main())
