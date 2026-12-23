#!/usr/bin/env python3
"""
Command-injection regression tests for BlackSentinel Strike.

These prove that operator- or target-supplied values (hostnames, URLs, banners,
file names) can never break out of the command they are placed in. The whole
framework now executes external tools WITHOUT a shell (modules.safe_exec), so a
target such as ``x; touch /tmp/pwned`` is handed to the tool as inert argv
tokens and the extra ``touch`` is never run.

No scan is ever run against a third-party host here: the tests either use
harmless local binaries (echo/printf) that are present everywhere, or they
record the argv that *would* be executed without running the real tool.
"""

import os
import sys
import subprocess
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules import safe_exec  # noqa: E402
from modules.web import WebExplorer  # noqa: E402


@pytest.fixture
def marker(tmp_path):
    """A path that must NOT exist after an injection attempt."""
    return tmp_path / "pwned"


# Payloads an attacker would smuggle through a hostname/URL field. Hostnames and
# URLs cannot contain spaces, so the realistic ones have none; a couple of
# space-bearing ones are included to show they still never reach a shell.
INJECTIONS = [
    "x;touch{m}",
    "x&&touch{m}",
    "x||touch{m}",
    "x|touch{m}",
    "x`touch{m}`",
    "x$(touch{m})",
    "x;touch {m}",
    "x && touch {m}",
]


# --------------------------------------------------------------------------- #
# safe_exec.run  -- pure argv, no shell, no pipe interpretation
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("tpl", INJECTIONS)
def test_run_is_shell_free(marker, tpl):
    payload = tpl.format(m=marker)
    # Mimics how a module builds a command: a fixed tool + an untrusted value.
    safe_exec.run(f"echo scanning {payload}", capture_output=True, text=True)
    assert not marker.exists(), f"injection executed via run(): {payload!r}"


@pytest.mark.parametrize("tpl", INJECTIONS)
def test_run_capture_is_shell_free(marker, tpl):
    payload = tpl.format(m=marker)
    # A template that genuinely uses a pipe + redirect, like the legacy code.
    safe_exec.run_capture(f"echo scanning {payload} 2>/dev/null | cat")
    assert not marker.exists(), f"injection executed via run_capture(): {payload!r}"


@pytest.mark.parametrize("tpl", INJECTIONS)
def test_completed_is_shell_free(marker, tpl):
    payload = tpl.format(m=marker)
    cp = safe_exec.completed(f"echo scanning {payload}")
    assert isinstance(cp, subprocess.CompletedProcess)
    assert not marker.exists(), f"injection executed via completed(): {payload!r}"


def test_run_passes_injection_as_single_token(marker):
    # The ';' etc. end up inside argv tokens, never as shell syntax.
    payload = f"x;touch{marker}"
    cp = safe_exec.run(["echo", payload], capture_output=True, text=True)
    assert cp.stdout.strip() == payload
    assert not marker.exists()


def test_real_pipeline_semantics_preserved():
    # run_capture still runs genuine pipes and redirections, shell-free.
    out, _, rc = safe_exec.run_capture("printf 'a\\nb\\na\\n' | grep a | wc -l")
    assert out.strip() == "2"
    assert rc == 0
    out, _, _ = safe_exec.run_capture("printf 'hello\\n' | tr a-z A-Z")
    assert out.strip() == "HELLO"


def test_run_capture_does_not_interpret_and_or(marker):
    # && and || are NOT interpreted by run_capture: an injected chain is inert.
    safe_exec.run_capture(f"echo x && touch {marker}")
    assert not marker.exists()
    safe_exec.run_capture(f"false || touch {marker}")
    assert not marker.exists()
    # completed_pipe (used by modules for real pipes) is safe for no-space targets
    safe_exec.completed_pipe(f"echo scan x&&touch{marker} | cat")
    assert not marker.exists()


# --------------------------------------------------------------------------- #
# validate_target -- option- and metacharacter-injection gate
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("bad", [
    "-oG/tmp/x",                 # option injection (leading '-')
    "--script=evil",
    "x; touch /tmp/pwned",       # command separator
    "a | nc attacker 4444",      # pipe
    "a && reboot",               # chain
    "$(id)", "`id`",             # command substitution
    "a>b", "a<b",                # redirection
    "host name",                 # whitespace
    "",                          # empty
])
def test_validate_target_rejects(bad):
    with pytest.raises(safe_exec.UnsafeCommandError):
        safe_exec.validate_target(bad)


@pytest.mark.parametrize("good", [
    "192.168.1.100", "10.0.0.0/24", "example.com",
    "sub.domain.test", "host-1", "2001:db8::1",
])
def test_validate_target_accepts(good):
    assert safe_exec.validate_target(good) == good


def test_validate_target_used_in_nmap_discovery(monkeypatch):
    import modules.network_utils as nu
    calls = []
    monkeypatch.setattr(safe_exec, "run_capture",
                        lambda c, **k: calls.append(c) or ("", "", 0))
    out = nu.run_nmap_discovery("-oN/etc/passwd")
    assert calls == [], "a '-'-leading target must be rejected before execution"
    assert "Error" in out or "error" in out.lower()


# --------------------------------------------------------------------------- #
# End-to-end through a real module (the gobuster example from the task)
# --------------------------------------------------------------------------- #
def test_directory_bruteforce_is_shell_free(marker, monkeypatch):
    """The target's ';touch' must reach gobuster as one inert argv token."""
    recorded = {}

    def fake_popen(argv, **kwargs):
        recorded["argv"] = argv
        recorded["is_list"] = isinstance(argv, (list, tuple))
        recorded["shell"] = kwargs.get("shell", False)

        class _P:
            stdout = iter(())
            returncode = 0

            def communicate(self, timeout=None):
                return ("", "")

            def wait(self, timeout=None):
                return 0
        return _P()

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    evil = f"http://x;touch{marker}"
    WebExplorer().directory_bruteforce(evil)

    assert recorded.get("is_list"), "command must be an argv list, not a shell string"
    assert recorded.get("shell") is False, "no shell may be used"
    # the injected target is one token given to gobuster's -u, not shell syntax
    assert evil in recorded["argv"]
    assert not marker.exists()


def test_directory_bruteforce_rejects_option_target():
    found = WebExplorer().directory_bruteforce("-oN/tmp/evil")
    assert found == []


def test_directory_bruteforce_runs_nothing_extra(marker, monkeypatch):
    """Belt-and-suspenders: even with a space-bearing payload, the only process
    ever spawned is the intended tool -- never a shell, never 'touch'."""
    spawned = []

    real_popen = subprocess.Popen

    def recording_popen(argv, **kwargs):
        spawned.append(argv)
        # run a harmless no-op instead of the (absent) real tool
        return real_popen([sys.executable, "-c", ""], **{
            k: v for k, v in kwargs.items() if k in ("stdin", "stdout", "stderr", "text")
        })

    monkeypatch.setattr(subprocess, "Popen", recording_popen)
    WebExplorer().directory_bruteforce(f"http://x; touch {marker}")
    assert not marker.exists()
    for argv in spawned:
        assert isinstance(argv, (list, tuple))
        assert argv[0] not in ("/bin/sh", "sh", "bash", "touch")
