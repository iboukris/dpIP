"""pytest fixtures.  run.sh owns the namespace and dpip_app; the fixtures
only check it is there, bound each test's runtime, and manage per-test
helpers (backend echo server, tc-netem impairment)."""

import contextlib
import os
import signal
import socket
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(__file__))
import dpip  # noqa: E402

TEST_TIMEOUT = int(os.environ.get("TEST_TIMEOUT", "60"))


def pytest_sessionstart(session):
    if not dpip.app_alive():
        pytest.exit("dpip_app is not running; use tests/run.sh (or make test)", 2)
    try:
        os.remove(os.path.join(dpip.TEMP, "throughput.txt"))
    except FileNotFoundError:
        pass


def pytest_terminal_summary(terminalreporter):
    try:
        with open(os.path.join(dpip.TEMP, "throughput.txt")) as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return
    terminalreporter.section("throughput (TAP, " + os.environ.get("BUILD", "debug") + " build)")
    for line in lines:
        terminalreporter.line("  " + line)


@pytest.fixture(params=["v4", "v6"])
def host(request):
    """dpip's address on the untagged interface, per IP version."""
    return dpip.HOSTS[request.param]


@pytest.fixture(params=["v4", "v6", "vlan4", "vlan6"])
def any_host(request):
    """Every address dpip serves: untagged and VLAN, both IP versions."""
    return dpip.HOSTS[request.param]


@pytest.fixture(autouse=True)
def _guard():
    """Abort the whole run if dpip_app died, and bound each test's runtime."""
    if not dpip.app_alive():
        pytest.exit("dpip_app died", 3)

    def on_alarm(signum, frame):
        raise TimeoutError(f"test exceeded {TEST_TIMEOUT}s")

    signal.signal(signal.SIGALRM, on_alarm)
    signal.alarm(TEST_TIMEOUT)
    yield
    signal.alarm(0)
    if not dpip.app_alive():
        pytest.exit("dpip_app died during the test", 3)


def _wait_listening(addr, port, udp, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if udp:
            out = dpip.run(["ss", "-Hlun"], check=False).stdout
        else:
            out = dpip.run(["ss", "-Hltn"], check=False).stdout
        if f":{port} " in out:
            return
        time.sleep(0.05)
    raise RuntimeError(f"backend never listened on {addr}:{port}")


@contextlib.contextmanager
def _backend(udp=False):
    """Echo server on the backend address the proxies forward to."""
    script = os.path.join(os.path.dirname(__file__), "echo_server.py")
    args = [sys.executable, script, "--address", dpip.BACKEND_ADDR,
            "--port", str(dpip.BACKEND_PORT)]
    if not udp:
        args.append("--tcp")
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait_listening(dpip.BACKEND_ADDR, dpip.BACKEND_PORT, udp)
        yield proc
    finally:
        proc.kill()
        proc.wait()


@pytest.fixture
def backend():
    with _backend(udp=False) as p:
        yield p


@pytest.fixture
def udp_backend():
    with _backend(udp=True) as p:
        yield p


@pytest.fixture
def netem():
    """Apply a tc-netem rule on the TAP for the duration of the test:
    netem("loss 10% delay 20ms")."""
    applied = []

    def apply(rule):
        dpip.run(["tc", "qdisc", "replace", "dev", dpip.TAP, "root", "netem"] + rule.split())
        applied.append(rule)

    yield apply
    if applied:
        dpip.run(["tc", "qdisc", "del", "dev", dpip.TAP, "root"], check=False)


@pytest.fixture
def netem_tx():
    """netem on what dpip sends, for its congestion control and loss
    recovery: the TAP's ingress goes through ifb0 (run.sh), netem there.
    netem_tx("loss 1% delay 10ms").  The TAP PMD owns the ingress qdisc,
    so only a filter of ours is added to it and removed."""
    applied = []

    def apply(rule):
        if not applied:
            dpip.run(["tc", "filter", "add", "dev", dpip.TAP, "ingress", "pref", "1",
                      "protocol", "all", "u32", "match", "u32", "0", "0",
                      "action", "mirred", "egress", "redirect", "dev", "ifb0"])
        dpip.run(["tc", "qdisc", "replace", "dev", "ifb0", "root", "netem"] + rule.split())
        applied.append(rule)

    yield apply
    if applied:
        dpip.run(["tc", "filter", "del", "dev", dpip.TAP, "ingress", "pref", "1"], check=False)
        dpip.run(["tc", "qdisc", "del", "dev", "ifb0", "root"], check=False)
