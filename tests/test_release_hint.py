# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Axxlabs Limited
"""The gateway's release (SPEC §3.9, §7.2): every computer is told the gateway's version when it connects, and
before the hosted gateway restarts onto a new release the running one tells every connected computer its number.
Asked over the control socket by the operator's update script; an announcement that can't be sent never stops the
update."""

import asyncio
import logging
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from sha_gateway import announce, control, hub
from sha_gateway.protocol import GatewayRelease, Ping

from .conftest import Computer

ROOT = Path(__file__).resolve().parents[1]


async def ask(gateway, number: int = 9, timeout: float = 5) -> int:
    return await asyncio.to_thread(announce.announce, gateway.control_socket, number, timeout)


async def test_a_computer_is_told_the_gateways_version_each_time_it_connects(gateway):
    """So one that was offline catches up; the version is the one `/.well-known/sha-gateway.json` says."""
    import sha_gateway

    c = Computer(gateway)
    await c.connect()
    assert c.gateway_release == sha_gateway.__version__
    # Its `hello` says it will: a computer forgets another gateway's release when one doesn't (SPEC §3.9).
    assert "gateway_release" in c.gateway_features
    await c.ws.close()
    await c.connect()
    assert c.gateway_release == sha_gateway.__version__


async def test_a_computer_from_before_it_gets_no_version(gateway):
    old = Computer(gateway, features=("release",))  # what a build with the earlier, empty hint listed
    await old.connect()
    await old.send(Ping())
    assert (await old.recv()).t == "pong"  # nothing came before it


async def test_every_connected_computer_is_told(gateway):
    computers = [Computer(gateway) for _ in range(3)]
    for c in computers:
        await c.connect()
    assert await ask(gateway, 12) == 3
    for c in computers:
        assert await c.recv() == GatewayRelease(version="release 12")


async def test_the_announcement_carries_only_the_number(gateway, computer):
    """No address, no hash: what the release is comes from the computer's own source and keys."""
    await computer.connect()
    await ask(gateway, 12)
    assert await asyncio.wait_for(computer.ws.recv(), 3) == '{"t":"gateway_release","version":"release 12"}'


async def test_a_computer_from_before_it_isnt_sent_it(gateway, computer):
    """Optional frames go only to a side that lists the feature (SPEC §6.5)."""
    old = Computer(gateway, features=())
    await old.connect()
    await computer.connect()
    assert await ask(gateway) == 1
    await old.send(Ping())
    assert (await old.recv()).t == "pong"  # nothing came before it
    assert isinstance(await computer.recv(), GatewayRelease)


async def test_with_nobody_connected_it_answers_zero(gateway):
    assert await ask(gateway) == 0


class Stuck:
    async def send_frame(self, frame) -> None:
        await asyncio.sleep(3600)

    async def close(self, code: int = 1000) -> None:
        pass


class Fine:
    def __init__(self) -> None:
        self.got = []

    async def send_frame(self, frame) -> None:
        self.got.append(frame)

    async def close(self, code: int = 1000) -> None:
        pass


class Broken(Fine):
    async def send_frame(self, frame) -> None:
        raise ConnectionError


async def test_a_stuck_or_broken_connection_holds_nobody_up(monkeypatch):
    monkeypatch.setattr(hub, "SEND_TIMEOUT", 0.2)
    h, fine = hub.Hub(), [Fine(), Fine()]
    for i, conn in enumerate([Stuck(), fine[0], Broken(), fine[1]]):
        await h.attach_computer(conn, f"instance-{i}", set(), frozenset({"gateway_release"}))
    started = time.monotonic()
    assert await h.announce_release(9) == 2
    assert time.monotonic() - started < 2
    assert all(isinstance(f.got[0], GatewayRelease) for f in fine)


async def test_only_the_gateways_own_user_or_root_may_ask(gateway, computer, monkeypatch):
    assert control.allowed(os.getuid()) and control.allowed(0) and not control.allowed(os.getuid() + 1)
    await computer.connect()
    monkeypatch.setattr(control, "peer_uid", lambda sock: os.getuid() + 1)
    with pytest.raises((ValueError, OSError)):  # closed without an answer
        await ask(gateway)
    await computer.send(Ping())
    assert (await computer.recv()).t == "pong"  # no hint went out


async def test_the_kernel_names_the_caller():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with a, b:
        assert control.peer_uid(a) == os.getuid()


async def test_anything_but_the_one_command_does_nothing(gateway, computer):
    await computer.connect()

    def say(line: bytes) -> bytes:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect("\0" + gateway.control_socket)
            s.sendall(line)
            return s.makefile("rb").readline()

    for line in (b"shutdown\n", b"release\n", b"release nine\n", b"release 9 https://example.com\n"):
        assert await asyncio.to_thread(say, line) == b""
    await computer.send(Ping())
    assert (await computer.recv()).t == "pong"


async def test_the_socket_is_no_file_and_no_port(gateway, tmp_path):
    """Abstract: reachable only from the gateway's own network namespace (in a container: `docker exec`), and
    nothing is written (SPEC §6.7). HTTP has no way to ask."""
    import httpx

    assert not [p for p in tmp_path.rglob("*") if p.is_socket()]
    async with httpx.AsyncClient(base_url=gateway.url) as http:
        for path in ("/v1/release", "/v1/control", "/v1/announce", "/release"):
            assert (await http.post(path)).status_code in (404, 405)
            assert (await http.get(path)).status_code == 404


async def test_without_a_name_there_is_no_socket():
    assert await control.serve(hub.Hub(), "") is None


async def test_a_name_already_taken_doesnt_stop_the_gateway(gateway, caplog):
    caplog.set_level(logging.WARNING)
    assert await control.serve(hub.Hub(), gateway.control_socket) is None
    assert "no control socket" in caplog.text


async def test_the_hint_is_logged_as_a_count_only(gateway, computer, caplog):
    caplog.set_level(logging.DEBUG)
    await computer.connect()
    await ask(gateway)
    logged = "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("sha.gateway"))
    assert "release 9 announced to 1 computer(s)" in logged and computer.instance not in logged


# ---- the asking side: it never hangs and never stops the update


def test_no_gateway_is_an_error_at_once(monkeypatch, capsys):
    monkeypatch.setenv("SHA_GW_CONTROL_SOCKET", f"sha-gateway-test-nobody-{os.getpid()}")
    assert announce.main(["9"]) == 1
    assert "no release announced" in capsys.readouterr().err


def test_without_a_number_nothing_is_asked(capsys):
    """An update script from before the number (the operator's copy, replaced by hand) fails here and goes on."""
    for args in ([], ["nine"], ["9", "10"]):
        assert announce.main(args) == 1
    assert "usage" in capsys.readouterr().err


def test_a_gateway_that_doesnt_answer_is_given_up_on():
    name = f"sha-gateway-test-silent-{os.getpid()}"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as silent:
        silent.bind("\0" + name)
        silent.listen()
        started = time.monotonic()
        with pytest.raises(OSError):
            announce.announce(name, 9, timeout=0.3)
        assert time.monotonic() - started < 3


# ---- deploy/update.sh, with stand-ins for git and docker: what it runs, in order

GIT = """#!/bin/bash
case "$*" in
  fetch*) ;;
  rev-parse*) echo 1111111111111111111111111111111111111111 ;;
  archive*) tar -c -T /dev/null ;;
  cat-file*|merge-base*) ;;
  *) echo "git stand-in: $*" >&2; exit 1 ;;
esac
"""
# deploy/pick-release.sh has its own tests (test_pick_release.py): here it picks release 9 above the running one.
PICK = """#!/bin/bash
[ "$2" = sha-gateway ] && [ "${3:-0}" -lt 9 ] && echo "9 1111111111111111111111111111111111111111"
exit 0
"""
DOCKER = """#!/bin/bash
echo "$*" >> "$CALLS"
case "$*" in
  create*) echo cid ;;
  *" exec "*) exit "${EXEC_EXIT:-0}" ;;
esac
"""


def run_update(tmp_path: Path, *args: str, exec_exit: int = 0) -> tuple[subprocess.CompletedProcess, list[str]]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    for name, text in (("git", GIT), ("docker", DOCKER), ("pick", PICK)):
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    for d in ("src", "live", "state"):
        (tmp_path / d).mkdir(exist_ok=True)
    (tmp_path / "signers").write_text("release@axxlabs.ai ssh-ed25519 AAAA\n")
    calls = tmp_path / "calls"
    calls.unlink(missing_ok=True)
    env = {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "CALLS": str(calls),
        "EXEC_EXIT": str(exec_exit),
        "SHA_GW_SRC": str(tmp_path / "src"),
        "SHA_GW_LIVE": str(tmp_path / "live"),
        "SHA_GW_STATE": str(tmp_path / "state"),
        "SHA_RELEASE_SIGNERS": str(tmp_path / "signers"),
        "SHA_GW_UPDATE_LOCK": str(tmp_path / "lock"),
        "SHA_PICK_RELEASE": str(bin_dir / "pick"),
    }
    r = subprocess.run(
        ["bash", str(ROOT / "deploy" / "update.sh"), *args], env=env, capture_output=True, text=True, timeout=60
    )
    return r, calls.read_text().splitlines() if calls.exists() else []


needs_bash = pytest.mark.skipif(not shutil.which("bash") or not shutil.which("flock"), reason="needs bash and flock")


def index(calls: list[str], words: str) -> int:
    return next(i for i, c in enumerate(calls) if words in c)


@needs_bash
def test_a_release_is_announced_after_it_builds_and_before_the_restart(tmp_path):
    r, calls = run_update(tmp_path, "release")
    assert r.returncode == 0, r.stderr
    build = index(calls, "build -q -t localhost/sha-gateway:release")
    hint = index(calls, "exec -T gateway python -m sha_gateway.announce 9")
    restart = index(calls, "up -d --no-build gateway caddy")
    assert build < hint < restart
    assert "(release 9)" in r.stdout


@needs_bash
def test_a_hint_that_fails_never_stops_the_update(tmp_path):
    r, calls = run_update(tmp_path, "release", exec_exit=1)
    assert r.returncode == 0, r.stderr
    assert "release 9 not announced" in r.stderr
    assert index(calls, "up -d --no-build gateway caddy") > index(calls, "sha_gateway.announce")
    assert (tmp_path / "state" / "built-release").read_text().split() == ["1" * 40, "9"]


@needs_bash
def test_a_release_already_running_is_neither_announced_nor_restarted(tmp_path):
    run_update(tmp_path, "release")
    r, calls = run_update(tmp_path, "release")
    assert r.returncode == 0 and calls == []


@needs_bash
def test_staging_announces_nothing(tmp_path):
    """`main` isn't a release: the staging gateway restarts without a hint."""
    r, calls = run_update(tmp_path, "main", "1" * 40)
    assert r.returncode == 0, r.stderr
    assert not any("sha_gateway.announce" in c for c in calls)
    assert index(calls, "up -d --no-build gateway-staging caddy") >= 0


def test_the_hint_waits_a_few_seconds_at_most():
    """The script bounds the whole ask, whatever the gateway does."""
    script = (ROOT / "deploy" / "update.sh").read_text()
    assert 'timeout 20 "${compose[@]}" exec -T "$service" python -m sha_gateway.announce' in script
    assert announce.TIMEOUT < 20 and hub.SEND_TIMEOUT < announce.TIMEOUT
