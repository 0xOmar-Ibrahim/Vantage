"""Exercise the real subprocess plumbing in ToolAdapter via the Python exe."""

import sys

from vantage.adapters.base import ToolAdapter, tool_available


class PyAdapter(ToolAdapter):
    binary = sys.executable  # guaranteed to exist and accept -c


def test_tool_available_true_and_false():
    assert tool_available(sys.executable) is True
    assert tool_available("definitely-not-a-real-binary-xyz") is False


def test_run_captures_stdout():
    run = PyAdapter()._run(["-c", "print('hello')"])
    assert run.returncode == 0
    assert "hello" in run.stdout


def test_run_captures_nonzero_exit():
    run = PyAdapter()._run(["-c", "import sys; sys.exit(3)"])
    assert run.returncode == 3


def test_run_passes_stdin():
    code = "import sys; sys.stdout.write(sys.stdin.read().upper())"
    run = PyAdapter()._run(["-c", code], input_text="abc")
    assert run.stdout == "ABC"


def test_available_property_reflects_binary():
    a = PyAdapter()
    assert a.available is True
    a.binary = "nope-not-here"
    assert a.available is False
