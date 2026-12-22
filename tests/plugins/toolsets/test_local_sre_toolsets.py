"""Tests for the local SRE toolsets (local-sre/toolsets/local_machine.yaml) and the
production compose stack (docker-compose.prod.yaml).

The toolset scripts run on the host the agent diagnoses, so these tests guard the rules
from the toolset file's header: every parameter is assigned to a T_ shell variable and
validated before use. The compose tests guard the production security properties that are
easy to lose in a later edit.
"""

import re
from pathlib import Path

import pytest
import yaml

from holmes.core.tools import StructuredToolResultStatus, ToolInvokeContext
from holmes.plugins.toolsets import load_toolsets_from_file

_ROOT = Path(__file__).resolve().parents[3]
_TOOLSET_FILE = _ROOT / "local-sre" / "toolsets" / "local_machine.yaml"
_PROD_COMPOSE = _ROOT / "docker-compose.prod.yaml"

_RAW = yaml.safe_load(_TOOLSET_FILE.read_text())["toolsets"]
_RAW_TOOLS = {tool["name"]: tool for ts in _RAW.values() for tool in ts["tools"]}


def _tools():
    toolsets = load_toolsets_from_file(str(_TOOLSET_FILE))
    return {tool.name: tool for ts in toolsets for tool in ts.tools}


def _context(name: str) -> ToolInvokeContext:
    return ToolInvokeContext.model_construct(
        llm=None,
        max_token_count=100_000,
        tool_call_id="test",
        tool_name=name,
        request_context=None,
        session_approved_prefixes=[],
        user_approved=False,
        tool_number=None,
    )


def test_toolset_file_loads():
    tools = _tools()
    for name in ("local_kernel_events", "local_boot_history", "local_scheduled_jobs"):
        assert name in tools
    assert set(tools) == set(_RAW_TOOLS)


@pytest.mark.parametrize("tool_name", sorted(_RAW_TOOLS))
def test_params_only_reach_the_script_through_t_variables(tool_name):
    """`{{ param }}` may appear in a script only as `T_X={{ param }}` (shlex-quoted by Holmes)."""
    script = _RAW_TOOLS[tool_name].get("script", "")
    script = re.sub(r"\{% raw %\}.*?\{% endraw %\}", "", script, flags=re.S)
    for match in re.finditer(r"\{\{\s*(\w+)\s*\}\}", script):
        line_start = script.rfind("\n", 0, match.start()) + 1
        prefix = script[line_start : match.start()]
        assert re.fullmatch(r"\s*T_[A-Z_]+=", prefix), (
            f"{tool_name}: '{{{{ {match.group(1)} }}}}' used outside a T_X= assignment: "
            f"{script[line_start : match.end()]!r}"
        )


@pytest.mark.parametrize(
    "since",
    ["1 day ago; id", "$(id)", "`id`", "1 day ago | cat /etc/passwd", "-1d --file=/etc/shadow"],
)
def test_kernel_events_rejects_unsafe_since(since):
    tool = _tools()["local_kernel_events"]
    result = tool._invoke({"since": since}, _context(tool.name))
    assert result.status == StructuredToolResultStatus.ERROR
    assert "ERROR: since contains invalid characters" in (result.data or "")


class TestProdCompose:
    compose = yaml.safe_load(_PROD_COMPOSE.read_text())
    services = compose["services"]

    def _volume_sources(self, service):
        return [v.split(":")[0] for v in self.services[service].get("volumes", []) if isinstance(v, str)]

    def test_agent_has_no_raw_docker_socket(self):
        agent = self.services["agent"]
        assert "/var/run/docker.sock" not in self._volume_sources("agent")
        assert not any("DOCKER_GID" in str(g) for g in agent.get("group_add", []))
        assert agent["environment"]["DOCKER_HOST"] == "unix:///run/docker-proxy/docker.sock"

    def test_docker_proxy_is_read_only(self):
        proxy = self.services["docker-proxy"]
        args = proxy["command"]
        allowed_methods = {a.split("=")[0] for a in args if a.startswith("-allow")}
        assert allowed_methods == {"-allowGET", "-allowHEAD"}
        get_regex = next(a.split("=", 1)[1] for a in args if a.startswith("-allowGET="))
        # compose unescapes $$ to $; the proxy then sees an anchored regex
        pattern = re.compile(get_regex.replace("$$", "$"))
        for path in ("/v1.47/containers/json", "/v1.47/containers/web/logs", "/_ping", "/v1.47/info"):
            assert pattern.match(path), path
        for path in (
            "/v1.47/containers/web/archive",
            "/v1.47/containers/web/export",
            "/v1.47/containers/web/attach/ws",
            "/v1.47/secrets",
            "/v1.47/volumes",
            "/v1.47/containers/web/logs/../../secrets",
        ):
            assert not pattern.match(path), path
        assert "/var/run/docker.sock:/var/run/docker.sock:ro" in proxy["volumes"]
        assert proxy["network_mode"] == "none"

    def test_api_key_and_ui_login_required(self):
        assert "HOLMES_API_KEY:?" in _PROD_COMPOSE.read_text()
        assert self.services["ui"]["environment"]["UI_REQUIRE_AUTH"] == "true"
        blocked = self.services["agent"]["environment"]["HOLMES_PASSTHROUGH_BLOCKED_HEADERS"].split(",")
        assert {"authorization", "x-api-key", "cookie"} <= set(blocked)

    def test_agent_hardening(self):
        agent = self.services["agent"]
        assert agent["read_only"] is True
        assert agent["cap_drop"] == ["ALL"]
        assert agent["cap_add"] == ["NET_RAW"]
        assert agent["user"] == "65534:65534"
        assert agent["oom_score_adj"] > 0
        assert "mem_limit" in agent and "cpus" in agent and "pids_limit" in agent
        assert agent["environment"]["HOLMES_HOST"] == "127.0.0.1"
        assert "./local-sre/config.prod.yaml:/data/config.yaml:ro" in agent["volumes"]
