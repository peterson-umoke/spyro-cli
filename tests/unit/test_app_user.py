"""Login user and app user: a powerful login (root, or a sudo account) steps
down to the profile's `sudo_user` for app work, and files written into the app
belong to that user. The reverse of `su = true`."""

from __future__ import annotations

import os
import stat
import subprocess
import threading
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from spyro.cli import commands
from spyro.cli.main import main
from spyro.core.pty_engine import PTYRunner, root_command
from spyro.core.sync import SyncPin
from spyro.utils.config import parse_config

TOML = """\
[profiles.a]
host = "h.example.com"
user = "admin"
remote_path = "/var/www/app"
artisan = true
sudo = true
sudo_user = "www-data"

[profiles.r]
host = "h.example.com"
user = "root"
remote_path = "/var/www/app"
artisan = true
wordpress = true
sudo_user = "www-data"

[profiles.bare]
host = "h.example.com"
user = "root"
remote_path = "/var/www/app"
artisan = true
"""


@pytest.fixture
def project(tmp_path, monkeypatch):
    home, proj = tmp_path / "home", tmp_path / "proj"
    home.mkdir()
    proj.mkdir()
    (proj / "spyro.toml").write_text(TOML)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("SPYRO_PASSWORD", "pw")
    monkeypatch.chdir(proj)
    monkeypatch.setattr(commands, "_CHECK_CACHE", (False, ""))
    return proj


def invoke(*args, results=None):
    """Run the CLI with every remote call recorded; returns (result, [(argv, kwargs), ...])."""
    runner_cls = MagicMock()
    run = runner_cls.return_value.run
    if results is None:
        run.return_value = 0
    else:
        run.side_effect = results
    with patch.object(commands, "PTYRunner", runner_cls), patch.object(commands.time, "sleep") as sleep:
        result = CliRunner().invoke(main, ["-q", *args])
    return result, [(c.args[0], c.kwargs) for c in run.call_args_list], sleep


# ---------------------------------------------------------------------------
# Root login steps down to the app user
# ---------------------------------------------------------------------------


def test_a_root_login_counts_as_escalating(project):
    cfg = parse_config(project / "spyro.toml")
    assert cfg.get_profile("r").sudo and cfg.get_profile("bare").sudo


def test_a_root_login_inherited_from_ssh_config_counts_too(project, tmp_path, monkeypatch):
    ssh_config = tmp_path / "ssh_config"
    ssh_config.write_text("Host box\n  HostName h.example.com\n  User root\n")
    monkeypatch.setattr("spyro.utils.config.SSH_CONFIG_PATH", ssh_config)
    (project / "spyro.toml").write_text('[profiles.box]\nhost = "h.example.com"\nsudo_user = "www-data"\n')
    p = parse_config(project / "spyro.toml").get_profile("box")
    assert p.user == "root" and p.sudo


def test_root_shell_runs_sudo_commands_without_sudo_installed():
    """The real thing: `sudo -u X cmd` becomes `runuser -u X`, plain `sudo cmd` just runs."""
    # runuser is root-only (and absent on macOS), so a shell function stands in for it:
    # functions win over PATH, where the shim puts the real one first on Linux. The real
    # sudo, if any, is never reached either: the shim's own `sudo` function shadows it.
    fake_runuser = 'runuser() { [ "$1" = -u ] || return 64; u=$2; shift 3; printf "as-%s: " "$u"; "$@"; }; '
    out: list[str] = []
    ec = PTYRunner().run(
        ["sh", "-c", fake_runuser + root_command("sudo -u www-data echo app && sudo echo server")],
        on_output=out.append, timeout=10,
    )
    lines = [line.strip() for line in out if line.strip()]
    assert ec == 0 and lines == ["as-www-data: app", "server"], lines


def test_root_login_runs_artisan_as_the_app_user_without_a_password(project):
    result, calls, _ = invoke("artisan", "about", "-p", "r")
    assert result.exit_code == 0, result.output
    argv, kwargs = calls[-1]
    assert "runuser" in argv[-1] and "sudo -u www-data php artisan --no-interaction about" in argv[-1]
    assert kwargs["sudo_password"] == "" and not kwargs.get("su")


def test_root_login_without_an_app_user_still_runs_as_root(project):
    result, calls, _ = invoke("artisan", "about", "-p", "bare")
    assert result.exit_code == 0, result.output
    assert calls[-1][0][-1].endswith("&& sudo php artisan --no-interaction about")  # the shim runs it as root


def test_root_login_runs_wp_as_the_app_user(project):
    result, calls, _ = invoke("wp", "plugin", "list", "-p", "r")
    assert result.exit_code == 0, result.output
    assert "sudo -u www-data" in calls[-1][0][-1] and calls[-1][1]["sudo_password"] == ""


# ---------------------------------------------------------------------------
# The root install step: copy into place, give what it created to the owner
# ---------------------------------------------------------------------------


@pytest.fixture
def install(tmp_path):
    """Run _CP_INSTALL for real; `chown` is a stub that records what it was asked to change."""
    log = tmp_path / "chown.log"
    stub = tmp_path / "stub" / "chown"
    stub.parent.mkdir()
    stub.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >>{log}\n')
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR)

    def run(src, dest, owner="www-data:", mkdir_dir=""):
        done = subprocess.run(
            ["sh", "-c", commands._CP_INSTALL, "sh", str(src), str(dest), owner, str(mkdir_dir)],
            env={**os.environ, "PATH": f"{stub.parent}:{os.environ['PATH']}"},
            capture_output=True, text=True,
        )
        assert done.returncode == 0, done.stderr
        return sorted(log.read_text().splitlines()) if log.exists() else []

    return run


def test_install_gives_a_new_file_to_the_owner(install, tmp_path):
    (tmp_path / "f.txt").write_text("new")
    (tmp_path / "app").mkdir()
    changed = install(tmp_path / "f.txt", tmp_path / "app")  # into a folder, like cp
    assert (tmp_path / "app" / "f.txt").read_text() == "new"
    assert changed == [f"-h -- www-data: {tmp_path}/app/f.txt"]


def test_install_overwrites_an_existing_file_without_touching_its_owner_or_mode(install, tmp_path):
    (tmp_path / "f.txt").write_text("new")
    target = tmp_path / ".env"
    target.write_text("old")
    target.chmod(0o640)
    assert install(tmp_path / "f.txt", target) == []
    assert target.read_text() == "new" and stat.S_IMODE(target.stat().st_mode) == 0o640


def test_install_of_a_folder_into_an_existing_tree_changes_only_what_is_new(install, tmp_path):
    src = tmp_path / "stage" / "theme"
    (src / "inc").mkdir(parents=True)
    (src / "style.css").write_text("new")
    (src / "inc" / "new.php").write_text("new")
    live = tmp_path / "themes" / "theme"
    live.mkdir(parents=True)
    (live / "style.css").write_text("old")
    changed = install(src, tmp_path / "themes")
    assert (live / "style.css").read_text() == "new"
    assert changed == [f"-h -- www-data: {live}/inc", f"-h -- www-data: {live}/inc/new.php"]


def test_install_creates_missing_folders_and_gives_them_to_the_owner(install, tmp_path):
    (tmp_path / "f.txt").write_text("new")
    (tmp_path / "app").mkdir()
    dest = tmp_path / "app" / "a" / "b" / "f.txt"
    changed = install(tmp_path / "f.txt", dest, mkdir_dir=dest.parent)
    assert dest.read_text() == "new"
    assert changed == [f"-h -- www-data: {tmp_path}/app/{rel}" for rel in ("a", "a/b", "a/b/f.txt")]


def test_install_without_an_owner_changes_no_ownership(install, tmp_path):
    (tmp_path / "f.txt").write_text("new")
    assert install(tmp_path / "f.txt", tmp_path / "app.conf", owner="") == []
    assert (tmp_path / "app.conf").read_text() == "new"


# ---------------------------------------------------------------------------
# cp, sync and env push: files written into the app belong to the app user
# ---------------------------------------------------------------------------


def test_the_app_user_owns_only_what_is_inside_the_app(project):
    p = parse_config(project / "spyro.toml").get_profile("a")
    assert commands._app_owner(p, "/var/www/app/storage/x") == "www-data"
    assert commands._app_owner(p, "/var/www/app") == "www-data"
    assert commands._app_owner(p, "/etc/nginx/conf.d/app.conf") == ""
    assert commands._app_owner(p, "/var/www/app/../../../etc/passwd") == ""
    assert commands._app_owner(p, "/var/www/application/x") == ""


def test_no_app_owner_when_the_login_user_is_the_app_user(project):
    p = parse_config(project / "spyro.toml").get_profile("a")
    p.sudo_user = "admin"
    assert commands._app_owner(p, "/var/www/app/x") == ""


def test_cp_into_the_app_installs_as_the_app_user_without_the_wait(project):
    (project / "f.txt").write_text("x")
    result, calls, sleep = invoke("cp", "f.txt", ":storage/f.txt", "-p", "a")
    assert result.exit_code == 0, result.output
    remote = [argv[-1] for argv, _ in calls if argv[0] == "ssh"]
    assert not any("-w" in cmd for cmd in remote)  # no permission preflight: the answer is known
    assert any("sudo sh -c" in cmd and "www-data:" in cmd and "/var/www/app/storage/f.txt" in cmd for cmd in remote)
    assert not any(argv[0] == "scp" and "/var/www/app" in argv[-1] for argv, _ in calls)  # staged, not direct
    sleep.assert_not_called()


def test_cp_outside_the_app_stays_a_root_write_with_the_wait(project):
    (project / "app.conf").write_text("x")
    result, calls, sleep = invoke("cp", "app.conf", "/etc/app.conf", "-p", "a", results=[42, 0, 0, 0])
    assert result.exit_code == 0, result.output
    install = next(argv[-1] for argv, _ in calls if "sudo sh -c" in argv[-1])
    assert "www-data" not in install
    sleep.assert_called_once_with(3)


def test_sync_into_the_app_installs_as_the_app_user(project):
    site = project / "site"
    site.mkdir()
    (site / "a.css").write_text("x")
    pin = SyncPin(local_path=str(site), remote_path="/var/www/app/public", profile="a")
    stop = threading.Event()
    stop.set()  # initial pass only
    runner_cls = MagicMock()
    runner_cls.return_value.run.return_value = 0
    with patch.object(commands, "PTYRunner", runner_cls):
        commands._run_sync_watch("a", [pin], stop=stop, initial=True)
    calls = [c.args[0] for c in runner_cls.return_value.run.call_args_list]
    assert any("sudo sh -c" in argv[-1] and "www-data:" in argv[-1] and "/var/www/app/public/a.css" in argv[-1]
               for argv in calls if argv[0] == "ssh")
    assert not any(argv[0] == "scp" and "/var/www/app" in argv[-1] for argv in calls)


def test_env_push_into_the_app_installs_as_the_app_user(project):
    (project / ".env").write_text("A=1\n")
    result, calls, _ = invoke("env", "push", "-p", "a")
    assert result.exit_code == 0, result.output
    assert any("sudo sh -c" in argv[-1] and "www-data:" in argv[-1] and "/var/www/app/.env" in argv[-1]
               for argv, _ in calls if argv[0] == "ssh")
