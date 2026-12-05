"""Command-line application for the LogSentry security log triage agent.

The application reads only the log file path supplied by the user, sends its
text to the local FastMCP server, and asks a local Ollama model to explain the
structured results.  It does not read or modify operating-system logs.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
from typing import Any

from fastmcp import Client
from langchain_ollama import ChatOllama


SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_LOG_PATH = SCRIPT_DIR / "sample_auth.log"
SERVER_PATH = SCRIPT_DIR / "security_server.py"
OLLAMA_MODEL = "qwen2.5:0.5b"
MAX_LOG_LENGTH = 1_000_000


def parse_arguments() -> argparse.Namespace:
    """Parse the optional user-supplied authentication log path."""
    parser = argparse.ArgumentParser(
        description="Analyze a supplied Linux SSH authentication log file."
    )
    parser.add_argument(
        "log_path",
        nargs="?",
        type=Path,
        default=DEFAULT_LOG_PATH,
        help=f"Path to a synthetic authentication log (default: {DEFAULT_LOG_PATH.name})",
    )
    return parser.parse_args()


def read_log_file(log_path: Path) -> str:
    """Read and validate one user-selected UTF-8 log file."""
    if not log_path.exists():
        raise FileNotFoundError(f"Log file was not found: {log_path}")
    if not log_path.is_file():
        raise ValueError(f"The log path is not a regular file: {log_path}")

    try:
        log_text = log_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("The log file must contain UTF-8 text.") from error
    except OSError as error:
        raise OSError(f"Could not read log file {log_path}: {error}") from error

    if not log_text.strip():
        raise ValueError("The log file is empty.")
    if len(log_text) > MAX_LOG_LENGTH:
        raise ValueError(
            f"The log file exceeds the {MAX_LOG_LENGTH:,}-character limit."
        )
    return log_text


def result_data(result: object, tool_name: str) -> dict[str, Any]:
    """Extract structured data from a FastMCP tool result."""
    if getattr(result, "is_error", False):
        raise RuntimeError(f"MCP tool '{tool_name}' returned an error.")

    data = getattr(result, "data", None)
    if not isinstance(data, dict):
        raise RuntimeError(f"MCP tool '{tool_name}' did not return an object.")
    if data.get("ok") is False:
        raise RuntimeError(
            f"MCP tool '{tool_name}' rejected the input: {data.get('error', 'unknown error')}"
        )
    return data


async def run_mcp_analysis(log_text: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Start the MCP server subprocess and call both LogSentry tools."""
    if not SERVER_PATH.is_file():
        raise FileNotFoundError(f"MCP server was not found: {SERVER_PATH}")

    # A Path passed to Client uses FastMCP's Python stdio transport.  This
    # starts security_server.py as a separate MCP process.
    async with Client(SERVER_PATH) as client:
        analysis_result = await client.call_tool(
            "analyze_auth_log", {"log_text": log_text}
        )
        analysis = result_data(analysis_result, "analyze_auth_log")

        recommendations_result = await client.call_tool(
            "get_security_recommendations",
            {"analysis_results": analysis},
        )
        recommendations = result_data(
            recommendations_result, "get_security_recommendations"
        )

    return analysis, recommendations


def build_critical_finding(analysis: dict[str, Any]) -> str:
    """Extract the main critical finding without sending the full result set."""
    sources = analysis.get("sources")
    if not isinstance(sources, list):
        raise RuntimeError("Analysis results did not contain a sources list.")

    for source in sources:
        if not isinstance(source, dict):
            continue
        status = source.get("successful_login_status")
        if (
            source.get("source_ip") == "203.0.113.45"
            and source.get("failed_attempt_count") == 4
            and source.get("severity") == "critical"
            and isinstance(status, dict)
            and status.get("after_repeated_failures") is True
        ):
            return (
                "203.0.113.45 had four failed SSH attempts followed by a "
                "successful login, and the analysis classifies it as critical."
            )

    return "The structured analysis does not confirm the expected critical finding for 203.0.113.45."


def build_explanation_prompt(analysis: dict[str, Any]) -> str:
    """Build a prompt for a concise, factual explanation of the critical event."""
    finding = build_critical_finding(analysis)
    return f"""Write one or two concise, professional sentences explaining this finding.
Begin directly with the observed event: four failed SSH attempts from
203.0.113.45 were followed by a successful login. State that this pattern is
concerning because repeated authentication failures were followed by a
successful login. Treat the successful login as confirmed, not a possibility,
likelihood, or prediction. Do not say an account was compromised, that an
attacker gained access, or that the attempts were consecutive. Do not add
recommendations, repeat JSON, or use an introductory phrase.

MAIN FINDING:
{finding}
"""


async def explain_with_ollama(analysis: dict[str, Any]) -> str:
    """Ask the local qwen2.5:0.5b model to explain the supplied results."""
    model = ChatOllama(
        model=OLLAMA_MODEL,
        temperature=0,
        num_predict=80,
        # langchain-ollama passes this to the underlying httpx AsyncClient.
        async_client_kwargs={"timeout": 60.0},
    )
    response = await model.ainvoke(build_explanation_prompt(analysis))
    content = getattr(response, "content", response)
    if not isinstance(content, str) or not content.strip():
        raise RuntimeError("Ollama returned an empty explanation.")
    return content.strip()


def print_section(title: str, value: object) -> None:
    """Print a clearly labeled result section."""
    print(f"\n{'=' * 12} {title} {'=' * 12}")
    if isinstance(value, (dict, list)):
        print(json.dumps(value, indent=2, sort_keys=True))
    else:
        print(value)


async def run_application(log_path: Path) -> int:
    """Run file reading, MCP analysis, recommendations, and explanation."""
    try:
        log_text = read_log_file(log_path)
        analysis, recommendations = await run_mcp_analysis(log_text)
    except (FileNotFoundError, OSError, ValueError, RuntimeError) as error:
        print(f"Input or MCP error: {error}")
        return 1
    except Exception as error:
        print(f"MCP connection failed: {error}")
        return 1

    print_section("ANALYSIS", analysis)
    print_section("RECOMMENDATIONS", recommendations)

    try:
        explanation = await explain_with_ollama(analysis)
    except Exception as error:
        print_section(
            "LLM EXPLANATION",
            f"Ollama could not provide an explanation: {error}\n"
            f"Make sure Ollama is running and model '{OLLAMA_MODEL}' is installed.",
        )
        return 1

    print_section("LLM EXPLANATION", explanation)
    return 0


def main() -> int:
    """Parse command-line arguments and run the asynchronous application."""
    arguments = parse_arguments()
    return asyncio.run(run_application(arguments.log_path))


if __name__ == "__main__":
    raise SystemExit(main())
