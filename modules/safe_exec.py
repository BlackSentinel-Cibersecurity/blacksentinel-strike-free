#!/usr/bin/env python3
"""
Shell-free command execution for BlackSentinel Strike.

Every external tool this framework drives (nmap, gobuster, curl, hydra, ...) is
invoked against operator-supplied or scanned-target-supplied values: hostnames,
URLs, banners, file names. Passing those through a system shell (``shell=True``)
turns any ``;``, ``|``, ``$()`` or backtick in a target into attacker-controlled
command execution on the operator's own machine.

This module is the single place that talks to :mod:`subprocess`. It offers:

* :func:`run` / :func:`check_output` / :func:`popen` -- run a command WITHOUT a
  shell. A command string is tokenised with :func:`shlex.split`, so a target
  such as ``x; touch /tmp/pwned`` becomes inert argv tokens handed to the tool,
  never shell syntax. This is injection-proof by construction and is the default
  everywhere.

* :func:`run_capture` -- a shell-free interpreter for the pipelines the legacy
  code expressed as shell strings (``a | b``, ``2>/dev/null``, ``cmd || echo
  fallback``). Each stage is executed with ``shell=False``; the ``|``, ``&&``,
  ``||`` and redirection operators are honoured in Python, so no shell ever sees
  the interpolated values.

* :func:`validate_target` / :func:`quote` -- reject option-injection
  (values starting with ``-``) and shell metacharacters, and quote values for
  the rare command that genuinely needs the system shell via :func:`sh`.

* :func:`sh` -- the ONE audited ``shell=True`` entry point, for commands that
  truly need shell features. Callers must have validated/quoted every
  untrusted value first; see the function docstring.
"""

import os
import shlex
import shutil
import stat
import subprocess

__all__ = [
    "UnsafeCommandError",
    "validate_target",
    "validate_arg",
    "validate_url",
    "quote",
    "which",
    "run",
    "completed",
    "completed_pipe",
    "check_output",
    "popen",
    "run_capture",
    "run_or",
    "run_lines",
    "sh_text",
    "run_first",
    "run_seq",
    "sh",
]

# Characters that carry meaning to a shell. A value containing any of these must
# never reach a shell unquoted, and is never a legitimate hostname/URL/port.
_SHELL_METACHARS = set(";&|<>`$(){}[]!*?\n\r\t\\\"'")


class UnsafeCommandError(ValueError):
    """Raised when an argument would be unsafe to pass to a command."""


def validate_target(value, *, allow_empty=False, field="target"):
    """Return ``value`` as a str if it is safe to use as a command argument.

    Rejects values that start with ``-`` (which a tool would read as an option,
    e.g. ``--output=/etc/passwd``) and values containing shell metacharacters.
    Use this on anything derived from operator input or from a scanned target
    before it is placed into a command line.
    """
    if value is None or value == "":
        if allow_empty:
            return ""
        raise UnsafeCommandError(f"empty {field} is not allowed")
    s = str(value)
    if any(ch.isspace() for ch in s):
        raise UnsafeCommandError(f"{field} contains whitespace: {s!r}")
    if s.startswith("-"):
        raise UnsafeCommandError(
            f"refusing {field} that looks like a command option: {s!r}"
        )
    bad = sorted(_SHELL_METACHARS & set(s))
    if bad:
        raise UnsafeCommandError(
            f"refusing {field} with shell metacharacter(s) {bad}: {s!r}"
        )
    return s


def quote(value):
    """Shell-quote a single value for use in a :func:`sh` command string."""
    return shlex.quote(str(value))


# --- safe filesystem predicates ------------------------------------------- #
# These replace shell `test`/`&&`/`||` probes so a decision is never made on a
# word that a broken shell command failed to print. They always run and return
# a reliable bool (missing/erroring paths count as the negative, never a crash).

def path_exists(path):
    return os.path.exists(path)


def is_file(path):
    return os.path.isfile(path)


def is_readable(path):
    return os.access(path, os.R_OK)


def is_writable(path):
    return os.access(path, os.W_OK)


def is_socket(path):
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:
        return False


def which(tool):
    """Return the path to ``tool`` on PATH, or None (``shutil.which``)."""
    return shutil.which(tool)


def validate_arg(value, *, field="arg"):
    """Return ``value`` if it is safe as a single argument to a shell-free command.

    Commands are executed as argv lists (no shell), so shell metacharacters in a
    value are inert -- they can only ever be one argv token. The two things that
    still matter are a leading ``-`` (which the tool would read as an option, e.g.
    ``nmap --script=...`` or ``-oN/etc/file``) and whitespace/control characters
    (which split the value into extra argv tokens, smuggling options, and which
    are also the only way a value could open a new pipe stage in
    :func:`run_capture`). This is laxer than :func:`validate_target` -- it allows
    URLs, CIDRs and ``host:port`` -- and is the right check for a positional
    target/url/host passed to a shell-free command. Use :func:`validate_target`
    (also rejects metacharacters) or :func:`quote` for values that reach a shell.
    """
    if value is None or value == "":
        raise UnsafeCommandError(f"empty {field} is not allowed")
    s = str(value)
    if any(ch.isspace() for ch in s) or any(ord(ch) < 0x20 for ch in s):
        raise UnsafeCommandError(f"{field} contains whitespace/control chars: {s!r}")
    if s.startswith("-"):
        raise UnsafeCommandError(
            f"refusing {field} that looks like a command option: {s!r}"
        )
    return s


def validate_url(value, *, field="url"):
    """Alias of :func:`validate_arg` for URL parameters (kept for readability)."""
    return validate_arg(value, field=field)


def _argv(cmd):
    """Normalise a command to an argv list without invoking a shell."""
    if isinstance(cmd, (list, tuple)):
        return [str(a) for a in cmd]
    return shlex.split(cmd)


def check_output(cmd, **kwargs):
    """Like :func:`run` but returns stdout; shell-free."""
    kwargs.pop("shell", None)
    return subprocess.check_output(_argv(cmd), **kwargs)


def popen(cmd, **kwargs):
    """Like :func:`run` but returns a ``Popen``; shell-free."""
    kwargs.pop("shell", None)
    return subprocess.Popen(_argv(cmd), **kwargs)


# --- shell-free pipeline interpreter -------------------------------------- #

_REDIR_DEVNULL_ERR = {"2>/dev/null", "2>", "/dev/null"}


def _parse_stage(tokens):
    """Split a stage's tokens into (argv, stdout_target, stderr_target).

    Redirection operators are interpreted here (not by a shell). Targets are
    one of: None (inherit/capture), subprocess.DEVNULL, subprocess.STDOUT, or a
    ``("file", path, append)`` tuple.
    """
    argv = []
    stdout_to = None
    stderr_to = None
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        nxt = tokens[i + 1] if i + 1 < len(tokens) else None
        # ONLY noise-suppression / stream-merge redirections are honoured, and
        # only to /dev/null or &1. Any redirection to a real file (or stdin
        # redirection) is refused -- a value interpolated into a command must
        # never be able to add one (that was an arbitrary-file-write primitive),
        # and real file output must be written from Python, not shell syntax.
        if tok in ("2>/dev/null", "2>", "2>>"):
            if tok == "2>/dev/null" or nxt == "/dev/null":
                stderr_to = subprocess.DEVNULL
                i += 1 if tok == "2>/dev/null" else 2
                continue
            if nxt == "&1":
                stderr_to = subprocess.STDOUT
                i += 2
                continue
            raise UnsafeCommandError(f"refusing stderr redirection to a file: {tok} {nxt!r}")
        if tok == "2>&1":
            stderr_to = subprocess.STDOUT
            i += 1
            continue
        if tok in (">/dev/null", "1>/dev/null"):
            stdout_to = subprocess.DEVNULL
            i += 1
            continue
        if tok in (">", ">>", "1>", "1>>"):
            if nxt == "/dev/null":
                stdout_to = subprocess.DEVNULL
                i += 2
                continue
            raise UnsafeCommandError(f"refusing stdout redirection to a file: {tok} {nxt!r}")
        if tok == "<" or tok.startswith("<"):
            raise UnsafeCommandError(f"refusing input redirection: {tok}")
        # No ~ expansion: a shell would do it, we do not; the token is literal.
        argv.append(tok)
        i += 1
    return argv, stdout_to, stderr_to


def _run_argv_pipeline(stages, timeout, text):
    """Run explicit argv-list stages piped together, no shell.

    ``stages`` is a list of argv lists, e.g. ``[["curl", url], ["head", "-20"]]``.
    Because each value is already its own argv element, nothing a value contains
    can open a new stage -- this is the safe way to express a pipeline. stderr of
    every stage is discarded (equivalent to the ``2>/dev/null`` the shell
    versions used); the final stage's stdout is captured.
    """
    argv_stages = [[str(a) for a in stage] for stage in stages]
    procs = []
    prev_stdout = subprocess.DEVNULL  # first stage gets no terminal stdin (no hangs)
    last = len(argv_stages) - 1
    try:
        for idx, argv in enumerate(argv_stages):
            if not argv:
                raise UnsafeCommandError("empty pipeline stage")
            proc = subprocess.Popen(
                argv, stdin=prev_stdout,
                stdout=subprocess.PIPE,
                stderr=(subprocess.PIPE if idx == last else subprocess.DEVNULL),
                text=text,
            )
            procs.append(proc)
            if hasattr(prev_stdout, "close"):
                prev_stdout.close()
            prev_stdout = proc.stdout
        final = procs[-1]
        out, err = final.communicate(timeout=timeout)
        for p in procs[:-1]:
            try:
                p.wait(timeout=1)
            except Exception:
                p.kill()
        return out or "", err or "", final.returncode
    except subprocess.TimeoutExpired:
        for p in procs:
            p.kill()
        raise


def run_capture(cmd, timeout=None, text=True):
    """Run a PIPELINE WITHOUT a shell; return ``(out, err, rc)``.

    Preferred form: ``cmd`` is a list of argv lists -- one per pipe stage, e.g.
    ``[["curl", url], ["head", "-20"]]``. Each value is its own argv element, so
    nothing a value contains can ever open a new stage: safe for arbitrary input.

    Legacy form: ``cmd`` is a command string. Stage boundaries are the ``|``
    tokens of the *template*; ``&&`` / ``||`` are NOT interpreted and file
    redirections are refused, but a bare ``|`` surrounded by spaces does start a
    new stage, so any untrusted value interpolated into a string template must be
    whitespace-free (a host/IP/URL always is) or wrapped with :func:`quote`.
    Prefer the argv-list form, or :func:`run`/:func:`completed` for no-pipe
    commands (which are safe for arbitrary input).
    """
    if isinstance(cmd, (list, tuple)):
        if cmd and isinstance(cmd[0], (list, tuple)):
            return _run_argv_pipeline(cmd, timeout, text)  # list of argv stages
        proc = subprocess.run(  # single argv list
            [str(a) for a in cmd], capture_output=True, text=text, timeout=timeout
        )
        return proc.stdout or "", proc.stderr or "", proc.returncode
    # STRING form: run as a SINGLE command, NO pipe splitting. A ``|`` in the
    # string is an inert argv token, so an interpolated value can never open a
    # new pipe stage. For a real pipeline, pass a list of argv lists.
    cp = run(cmd, timeout=timeout, text=text)
    return cp.stdout or "", cp.stderr or "", cp.returncode


def run_or(argv, fallback=None, timeout=None):
    """Run ``argv`` shell-free; replace a ``tool ... || echo 'fallback'`` pattern.

    Returns combined stdout+stderr on success. On a non-zero exit it returns
    ``fallback`` (the message the shell ``|| echo`` would have printed) when one
    is given. A missing tool, a timeout, or a failure with no fallback returns an
    explicit ``[could not run: ...]`` string -- never an empty string and never a
    word a caller would read as a positive finding, so a check that could not run
    is never mistaken for a clean or successful result.
    """
    tool = argv[0] if argv else "?"
    try:
        cp = run(argv, timeout=timeout)
    except FileNotFoundError:
        return f"[could not run: '{tool}' not found]"
    except subprocess.TimeoutExpired:
        return f"[could not run: '{tool}' timed out]"
    if cp.returncode != 0:
        if fallback is not None:
            return fallback
        out = (cp.stdout or "") + (cp.stderr or "")
        return out if out.strip() else f"[could not run: '{tool}' exited {cp.returncode}]"
    return (cp.stdout or "") + (cp.stderr or "")


def run_first(argvs, fallback=None, timeout=None):
    """Try each argv list in turn; return the first that runs (exit 0 or output).

    Replaces a cross-tool ``a 2>/dev/null || b 2>/dev/null`` fallback where ``a``
    and ``b`` are different tools (e.g. ``uname -a || systeminfo``). If none runs,
    returns ``fallback`` or an explicit ``[could not run: ...]``.
    """
    tried = []
    for argv in argvs:
        tool = argv[0] if argv else "?"
        tried.append(tool)
        try:
            cp = run(argv, timeout=timeout)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        out = (cp.stdout or "") + (cp.stderr or "")
        if cp.returncode == 0 or out.strip():
            return out
    if fallback is not None:
        return fallback
    return f"[could not run: none of {tried} available]"


def run_seq(argvs, timeout=None):
    """Run several argv commands in sequence (shell ``;``) and concatenate output.

    Replaces ``a {t}; b {t}; c {t}`` where each stage is an independent command.
    A missing tool/timeout for one stage yields an explicit could-not-run line
    for that stage, not an empty string.
    """
    parts = []
    for argv in argvs:
        tool = argv[0] if argv else "?"
        try:
            cp = run(argv, timeout=timeout)
            parts.append((cp.stdout or "") + (cp.stderr or ""))
        except FileNotFoundError:
            parts.append(f"[could not run: '{tool}' not found]")
        except subprocess.TimeoutExpired:
            parts.append(f"[could not run: '{tool}' timed out]")
    return "\n".join(parts)


def sh_text(cmd, timeout=None):
    """Run a CONSTANT command string through the audited shell; return text.

    For fixed local-inspection commands that genuinely use shell features
    (``&&``, ``||``, ``;``, ``|``, ``$(...)``) and contain NO interpolated value.
    Never pass an f-string with untrusted data here -- use argv helpers for that.
    Returns stdout+stderr, or an explicit ``[could not run: ...]`` on failure.
    """
    try:
        cp = sh(cmd, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "[could not run: timed out]"
    except Exception as exc:  # pragma: no cover - defensive
        return f"[could not run: {exc}]"
    return (cp.stdout or "") + (cp.stderr or "")


def run_lines(argv, contains=None, exclude=None, head=None, tail=None, timeout=None):
    """Run ``argv`` shell-free and post-filter its output lines in Python.

    Replaces ``tool ... | grep [-i] PAT | grep -v X | head -N`` pipelines:
    ``contains`` keeps lines containing any of the given substrings (case-
    insensitive), ``exclude`` drops lines containing any of them, ``head`` keeps
    the first N lines. A missing tool or timeout returns an explicit
    ``[could not run: ...]`` string, never an empty/"clean"-looking result.
    """
    tool = argv[0] if argv else "?"
    try:
        cp = run(argv, timeout=timeout)
    except FileNotFoundError:
        return f"[could not run: '{tool}' not found]"
    except subprocess.TimeoutExpired:
        return f"[could not run: '{tool}' timed out]"
    lines = ((cp.stdout or "") + (cp.stderr or "")).splitlines()
    if contains is not None:
        pats = [contains] if isinstance(contains, str) else contains
        lines = [ln for ln in lines if any(p.lower() in ln.lower() for p in pats)]
    if exclude is not None:
        bad = [exclude] if isinstance(exclude, str) else exclude
        lines = [ln for ln in lines if not any(b.lower() in ln.lower() for b in bad)]
    if head is not None:
        lines = lines[:head]
    if tail is not None:
        lines = lines[-tail:]
    return "\n".join(lines)


def _argv_and_redirects(cmd):
    """shlex-split ``cmd`` and pull out redirection tokens (no shell, no pipe)."""
    argv, stdout_to, stderr_to = _parse_stage(shlex.split(cmd))
    return argv, stdout_to, stderr_to


def run(cmd, **kwargs):
    """Run ``cmd`` WITHOUT a shell and return a ``CompletedProcess``.

    ``cmd`` may be an argv list or a plain command string. A string is tokenised
    with :func:`shlex.split`; stdout/stderr redirection tokens (``2>/dev/null``,
    ``2>&1``, ``>/dev/null`` ...) are interpreted in Python. No pipe, ``&&`` or
    ``||`` is interpreted and no shell is ever used, so every metacharacter in an
    interpolated target/URL/banner is an inert argv token -- injection-proof for
    arbitrary input. Any ``shell=`` keyword is ignored.
    """
    kwargs.pop("shell", None)
    timeout = kwargs.pop("timeout", None)
    text = kwargs.pop("text", True)
    kwargs.pop("capture_output", None)
    if isinstance(cmd, (list, tuple)):
        argv, stdout_to, stderr_to = [str(a) for a in cmd], None, None
    else:
        argv, stdout_to, stderr_to = _argv_and_redirects(cmd)
    # stdout_to / stderr_to are only ever None / DEVNULL / STDOUT -- file
    # redirections are refused by _parse_stage, so no file is ever opened here.
    stdout = subprocess.PIPE if stdout_to is None else stdout_to
    stderr = subprocess.PIPE if stderr_to is None else stderr_to
    proc = subprocess.Popen(argv, stdout=stdout, stderr=stderr, text=text, **kwargs)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)


def completed(cmd, timeout=None, text=True):
    """Shell-free drop-in for ``subprocess.run(cmd, shell=True, ...)``.

    Pure argv execution (plus redirection) via :func:`run`: NO pipe/``&&``/``||``
    interpretation, so it is injection-proof for arbitrary input. Use
    :func:`completed_pipe` only for a command that truly needs a ``|`` pipe.
    """
    return run(cmd, timeout=timeout, text=text)


def completed_pipe(cmd, timeout=None, text=True):
    """Like :func:`completed` but for a genuine ``|`` pipeline (via
    :func:`run_capture`). Untrusted values in the pipeline must be whitespace-
    free (hosts/IPs/URLs) or wrapped with :func:`quote`."""
    out, err, rc = run_capture(cmd, timeout=timeout, text=text)
    return subprocess.CompletedProcess(cmd, rc, out, err)


def sh(cmd, **kwargs):
    """Run ``cmd`` through the system shell -- the ONE audited ``shell=True``.

    Use this ONLY for a command that genuinely needs shell features that
    :func:`run_capture` does not interpret (e.g. process substitution). EVERY
    value in ``cmd`` that comes from operator input or a scanned target MUST
    already be wrapped with :func:`quote` and, where it is a host/target,
    checked with :func:`validate_target`. There are no such callers at present;
    prefer :func:`run` or :func:`run_capture`.
    """
    # The ONLY shell=True in the codebase: sole audited shell path; callers
    # must pre-quote every untrusted value (see docstring). All other execution
    # is shell-free (run/run_capture/popen), so B602 stays fully enforced in CI.
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    return subprocess.run(cmd, shell=True, **kwargs)  # nosec B602
