"""Locations used by the selected assistant's user-scoped MCP registry."""
import os
from pathlib import Path


def is_claude():
    return os.environ.get("XUI_AGENT_HOST", "codex") == "claude-code"


def host_name():
    return "Claude Code" if is_claude() else "Codex"


def profile_dir():
    if is_claude():
        return Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude").resolve()
    return Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").resolve()


def registry_path():
    if not is_claude():
        return profile_dir() / "config.toml"
    local = profile_dir() / ".claude.json"
    return local if os.environ.get("CLAUDE_CONFIG_DIR") or local.is_file() else Path.home() / ".claude.json"
