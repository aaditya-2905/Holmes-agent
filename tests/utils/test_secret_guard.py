"""Tests for holmes/utils/secret_guard.py (HOLMES_PROTECT_SECRETS)."""

import os
import subprocess
import sys
import textwrap

import pytest

from holmes.core.tools import StructuredToolResultStatus, ToolInvokeContext, YAMLTool
from holmes.plugins.toolsets.bash.common.bash import execute_bash_command
from holmes.utils import secret_guard

LLM_KEY = "sk-test-0123456789abcdefSECRET"
KUBE_TOKEN = "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3QifQ.kube-token-value"


@pytest.fixture
def protected(monkeypatch, tmp_path):
    kubeconfig = tmp_path / "config"
    kubeconfig.write_text(
        textwrap.dedent(
            f"""\
            apiVersion: v1
            kind: Config
            users:
              - name: agent
                user:
                  token: {KUBE_TOKEN}
            """
        )
    )
    monkeypatch.setattr(secret_guard, "PROTECT_SECRETS", True)
    monkeypatch.setenv("OPENAI_API_KEY", LLM_KEY)
    monkeypatch.setenv("HOLMES_APPROVAL_SIGNING_KEY", "signing-key-abcdef0123456789")
    monkeypatch.setenv("TRACE_TOKEN_USAGE", "true")  # sensitive-looking name, harmless value
    monkeypatch.setenv("KUBECONFIG", str(kubeconfig))
    monkeypatch.setenv("DOCKER_HOST", "unix:///run/docker-proxy/docker.sock")
    return kubeconfig


def _context(name="t"):
    return ToolInvokeContext.model_construct(
        llm=None,
        max_token_count=100_000,
        tool_call_id="t",
        tool_name=name,
        request_context=None,
        session_approved_prefixes=[],
        user_approved=True,
        tool_number=None,
    )


@pytest.mark.parametrize(
    "name",
    [
        "OPENAI_API_KEY",
        "GEMINI_API_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_ACCESS_KEY_ID",
        "HOLMES_API_KEY",
        "HOLMES_APPROVAL_SIGNING_KEY",
        "GITHUB_TOKEN",
        "DB_PASSWORD",
        "SENTRY_DSN",
        "CERTIFICATE",
    ],
)
def test_sensitive_names(name):
    assert secret_guard.is_sensitive_name(name)


@pytest.mark.parametrize("name", ["KUBECONFIG", "DOCKER_HOST", "HOST_ROOT", "PATH", "HOME", "MODEL", "HOLMES_PORT"])
def test_names_tools_need_are_kept(name):
    assert not secret_guard.is_sensitive_name(name)


def test_disabled_is_a_no_op(monkeypatch):
    monkeypatch.setattr(secret_guard, "PROTECT_SECRETS", False)
    monkeypatch.setenv("OPENAI_API_KEY", LLM_KEY)
    assert secret_guard.tool_subprocess_env() is None
    assert secret_guard.redact(f"key={LLM_KEY}") == f"key={LLM_KEY}"


def test_subprocess_env_drops_credentials(protected):
    env = secret_guard.tool_subprocess_env()
    assert "OPENAI_API_KEY" not in env
    assert "HOLMES_APPROVAL_SIGNING_KEY" not in env
    assert env["KUBECONFIG"] == str(protected)
    assert env["DOCKER_HOST"].startswith("unix://")
    assert "PATH" in env


def test_redact_env_and_kubeconfig_values(protected):
    text = f"a {LLM_KEY} b {KUBE_TOKEN} c true"
    assert secret_guard.redact(text) == "a [REDACTED] b [REDACTED] c true"
    nested = {"items": [f"x{LLM_KEY}", {"t": KUBE_TOKEN}], "n": 3}
    assert secret_guard.redact(nested) == {"items": ["x[REDACTED]", {"t": "[REDACTED]"}], "n": 3}


def test_redact_picks_up_kubeconfig_changes(protected):
    new_token = "rotated-token-0123456789abcdef"
    protected.write_text(f"users:\n  - name: a\n    user:\n      token: {new_token}\n")
    os.utime(protected, (1, 1))  # force a different mtime even within the same second
    assert secret_guard.redact(new_token) == "[REDACTED]"


def test_bash_tool_cannot_see_server_secrets(protected):
    out = execute_bash_command('echo "[$OPENAI_API_KEY]"; tr "\\0" "\\n" < /proc/self/environ | grep -c API_KEY', 10)
    assert LLM_KEY not in out.stdout
    assert out.stdout.splitlines()[0] == "[]"
    assert out.stdout.splitlines()[-1] == "0"


def test_tool_output_is_redacted(protected):
    tool = YAMLTool(
        name="read_kubeconfig",
        description="test",
        command=f"cat {protected}; echo {LLM_KEY}",
    )
    result = tool.invoke({}, _context(tool.name))
    assert result.status == StructuredToolResultStatus.SUCCESS
    assert KUBE_TOKEN not in result.data and LLM_KEY not in result.data
    assert result.data.count("[REDACTED]") == 2


def test_passthrough_keeps_listed_credentials_for_tools(protected, monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-0123456789abcdef")
    monkeypatch.setenv("HOLMES_PROTECT_SECRETS_PASSTHROUGH", " AWS_SECRET_ACCESS_KEY , ")
    env = secret_guard.tool_subprocess_env()
    assert env["AWS_SECRET_ACCESS_KEY"] == "aws-secret-0123456789abcdef"
    assert "OPENAI_API_KEY" not in env
    # still redacted if a tool prints it
    assert secret_guard.redact("k=aws-secret-0123456789abcdef") == "k=[REDACTED]"


def test_redact_other_objects_through_str(protected):
    class Blob:
        def __str__(self):
            return f"blob {LLM_KEY}"

    assert secret_guard.redact(Blob()) == "blob [REDACTED]"
    clean = object()
    assert secret_guard.redact(clean) is clean
    assert secret_guard.redact(42) == 42


def test_transformers_never_see_secrets(protected, monkeypatch):
    seen = []
    tool = YAMLTool(name="leaky", description="test", command=f"echo {LLM_KEY}")

    def spy(result):
        seen.append(result.data)
        return result

    monkeypatch.setattr(tool, "_apply_transformers", spy, raising=False)
    result = tool.invoke({}, _context(tool.name))
    assert seen and LLM_KEY not in seen[0] and "[REDACTED]" in seen[0]
    assert LLM_KEY not in result.data


@pytest.mark.skipif(sys.platform != "linux", reason="prctl is Linux-only")
def test_undumpable_server_environ_unreadable_to_children():
    """A child running as the same user can't read the non-dumpable parent's environ."""
    code = textwrap.dedent(
        """
        import os, subprocess
        from holmes.utils import secret_guard
        secret_guard.PROTECT_SECRETS = True
        assert secret_guard.make_process_undumpable()
        r = subprocess.run(["cat", f"/proc/{os.getpid()}/environ"], capture_output=True)
        print("leaked" if b"PARENT_ONLY_SECRET" in r.stdout else "blocked")
        """
    )
    env = dict(os.environ, PARENT_ONLY_SECRET="x" * 20)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=60)
    assert out.stdout.strip() == "blocked", out.stderr
