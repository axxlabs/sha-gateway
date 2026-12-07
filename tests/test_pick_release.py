# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Axxlabs Limited
"""deploy/pick-release.sh (SPEC 10.2.22-10.2.26): which signed release tag a server builds.

Real git and a throwaway SSH key in a throwaway repository; no network."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PICK = ROOT / "deploy" / "pick-release.sh"

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("git") and shutil.which("ssh-keygen")),
    reason="needs bash, git, ssh-keygen",
)


class Repo:
    def __init__(self, tmp: Path):
        self.dir = tmp / "repo"
        self.key = tmp / "key"
        self.other = tmp / "other"
        self.signers = tmp / "signers"
        for k in (self.key, self.other):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(k)], check=True)
        pub = self.key.with_suffix(".pub").read_text().split()
        self.signers.write_text(f'release@axxlabs.ai namespaces="git" {pub[0]} {pub[1]}\n')
        self.env = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@t",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@t",
        }
        self.git("init", "-q", "-b", "main")
        self.commits: dict[str, str] = {}

    def git(self, *args: str) -> str:
        self.dir.mkdir(exist_ok=True)
        return subprocess.run(
            ["git", *args], cwd=self.dir, env=self.env, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(self, name: str) -> str:
        self.git("commit", "-q", "--allow-empty", "-m", name)
        self.commits[name] = self.git("rev-parse", "HEAD")
        return self.commits[name]

    def tag(self, name: str, message: str, key: Path | None = None, signed: bool = True) -> None:
        if not signed:
            self.git("tag", "-a", name, "-m", message)
            return
        k = key or self.key
        self.git("-c", "gpg.format=ssh", "-c", f"user.signingkey={k}.pub", "tag", "-s", name, "-m", message)

    def pick(self, running: int, repo: str = "sha-gateway") -> tuple[str, str]:
        r = subprocess.run(
            ["bash", str(PICK), str(self.signers), repo, str(running)],
            cwd=self.dir,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert r.returncode == 0, r.stderr
        return r.stdout.strip(), r.stderr


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def test_a_signed_tag_under_another_name_is_refused(repo):
    """A higher ref pointing at an older signed tag object never builds; the real newer release does."""
    c1 = repo.commit("one")
    repo.tag("release-1", "sha-gateway release 1")
    c2 = repo.commit("two")
    repo.tag("release-2", "sha-gateway release 2")
    obj = repo.git("rev-parse", "refs/tags/release-1")
    repo.git("update-ref", "refs/tags/release-999", obj)
    out, err = repo.pick(0)
    assert out == f"2 {c2}"
    assert "refused release-999" in err
    assert repo.pick(1)[0] == f"2 {c2}"
    assert repo.pick(2)[0] == ""
    assert c1 != c2


def test_a_signed_tag_of_another_repo_is_refused(repo):
    repo.commit("one")
    repo.tag("release-5", "sha-app release 5")
    out, err = repo.pick(0)
    assert out == ""
    assert "refused release-5" in err


def test_a_tag_not_above_the_running_release_is_never_looked_at(repo):
    repo.commit("one")
    repo.tag("release-1", "sha-gateway release 1", signed=False)
    repo.commit("two")
    repo.tag("release-2", "sha-gateway release 2", key=repo.other)
    out, err = repo.pick(2)
    assert out == "" and err == ""


def test_a_bad_newer_tag_never_hides_a_good_older_one(repo):
    c1 = repo.commit("one")
    repo.tag("release-1", "sha-gateway release 1")
    repo.commit("two")
    repo.tag("release-2", "sha-gateway release 2", signed=False)
    repo.commit("three")
    repo.tag("release-3", "sha-gateway release 3", key=repo.other)
    repo.commit("four")
    repo.git("tag", "release-4")  # lightweight: no tag object at all
    out, err = repo.pick(0)
    assert out == f"1 {c1}"
    for n in (2, 3, 4):
        assert f"refused release-{n}" in err


def test_only_plain_numbers_count(repo):
    repo.commit("one")
    repo.tag("release-07", "sha-gateway release 07")
    repo.tag("release-8x", "sha-gateway release 8x")
    assert repo.pick(0)[0] == ""


def test_the_old_message_form_is_refused(repo):
    """Tags cut before the repo name was signed ("release N") are never built."""
    repo.commit("one")
    repo.tag("release-12", "release 12")
    assert repo.pick(11)[0] == ""


def test_the_copy_in_sha_app_is_identical():
    other = ROOT.parent / "sha-app" / "deploy" / "pick-release.sh"
    if not other.exists():
        pytest.skip("sha-app not checked out next to sha-gateway")
    assert other.read_bytes() == PICK.read_bytes()


def test_update_sh_takes_the_release_only_from_pick_release():
    script = (ROOT / "deploy" / "update.sh").read_text()
    assert '"$PICK" "$SIGNERS" sha-gateway' in script
    assert "verify-tag" not in script and "tag -l" not in script
