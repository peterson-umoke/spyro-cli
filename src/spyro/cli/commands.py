"""CLI command implementations for spyro."""

from __future__ import annotations

import json
import logging
import os
import posixpath
import shlex
import shutil
import time
import uuid
import socket
import subprocess
import sys
import threading
from pathlib import Path
from typing import Callable

import click
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from ..utils.config import (
    DatabaseConfig,
    ProfileConfig,
    SpyroConfig,
    generate_config,
    load_config,
    resolve_profile,
)
from ..core.db import (
    client_argv,
    client_env,
    fetch_remote_file,
    generate_connection_url,
    resolve_db_credentials,
)
from ..core.services import detect_all_services
from ..core.sync import (
    SyncPin, load_pins, add_pin, remove_pin,
    detect_framework, should_exclude, filter_files,
    FRAMEWORK_EXCLUSIONS, SENSITIVE_PATTERNS,
)
from ..core.pty_engine import PTYRunner, build_scp_args, build_ssh_args, root_command, su_command
from ..supervisor.state import (
    all_tunnels,
    get_tunnel,
    tunnel_alive,
)
from ..supervisor.tunnel import TunnelManager, db_local_port
from ..utils.paths import safe_quote
from ..utils.envdiff import redact_env

console = Console()
err_console = Console(stderr=True)
log = logging.getLogger("spyro")


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------


def _remote(line: str, prefix: str = "") -> None:
    """Print a line of remote output verbatim.

    Remote text must never be parsed as Rich markup (``[/var/www]`` raises,
    ``[stacktrace]`` silently vanishes) or emoji codes, nor re-wrapped.
    """
    console.print(Text(prefix + line), soft_wrap=True)


def _emit_json(obj: object) -> None:
    """Machine-readable output: plain stdout, never wrapped or highlighted."""
    click.echo(json.dumps(obj, indent=2, default=str))


def _report_exit(ec: int, timeout: float | None, prefix: str = "  ") -> None:
    if ec == 124:
        console.print(
            f"{prefix}[red]Timed out after {timeout:g}s. The remote command may still be "
            f"running; raise the limit with --timeout.[/red]"
        )
    elif ec != 0:
        console.print(f"{prefix}[red]Exit code: {ec}[/red]")


def _exit_with(ec: int) -> None:
    """Make a remote failure spyro's own exit status (``Exit code: N`` is only the message)."""
    if ec:
        raise SystemExit(ec)


def _profile_option(f: Callable) -> Callable:
    """``-p/--profile`` for single-profile commands: optional when spyro.toml has one
    profile or sets ``[defaults] profile`` (the rule ``artisan`` always had)."""
    return click.option(
        "--profile", "-p", default=None,
        callback=lambda ctx, param, value: value or resolve_profile(None),
        help="Profile name (optional with one profile or a [defaults] profile)",
    )(f)


def _open_master(p: "ProfileConfig", profile: str) -> None:
    """Log in once with the stored password, so the plain ``ssh`` calls that follow
    (``doctor``, ``ps``, service and WordPress detection: they cannot answer a
    password prompt) reuse that connection for ControlPersist seconds.

    Nothing stored means key or agent auth: nothing to do, and never a prompt.
    """
    from ..utils.keychain import get_credential

    password = get_credential(profile, p.user)
    if password:
        args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
        PTYRunner().run(args + ["-o", "ConnectTimeout=5", "true"], password=password, timeout=15)


def _sudo_prefix(p: "ProfileConfig", no_escalate: bool = False) -> str:
    """``sudo `` (or ``sudo -u <sudo_user> ``) for app commands, ``""`` when not escalating.

    Running the app as root leaves root-owned files in storage/ and cache/ that
    the web server user can no longer write; ``sudo_user`` avoids that.
    """
    if no_escalate or not p.sudo:
        return ""
    return f"sudo -u {safe_quote(p.sudo_user)} " if p.sudo_user else "sudo "


def _escalated(p: "ProfileConfig", profile: str, cmd: str) -> tuple[str, dict[str, object]]:
    """The remote command and PTYRunner credential kwargs for a *cmd* that uses sudo.

    sudo profiles: *cmd* as written; sudo's prompt gets the SSH user's password.
    ``su = true`` profiles (no root login, no sudo): the whole *cmd* runs in a
    root shell opened with ``su``, whose prompt gets the separately stored root
    password. Every caller needs a remote tty (``ssh -t``).
    """
    from ..utils.keychain import SU_ACCOUNT, prompt_for_credential

    if p.su:
        return su_command(cmd), {"sudo_password": prompt_for_credential(profile, SU_ACCOUNT), "su": True}
    if p.user == "root":  # already root: nothing to ask for, and sudo may not be installed
        return root_command(cmd), {"sudo_password": ""}
    return cmd, {"sudo_password": prompt_for_credential(profile, p.user)}


def _tunnel_for(config: SpyroConfig, profile_name: str):
    """A live tunnel for the profile, starting one if needed (exits with the ssh error on failure)."""
    state = get_tunnel(profile_name)
    if not (state and state.status == "running" and tunnel_alive(state)):
        console.print(f"[cyan]Starting tunnel for {profile_name}...[/cyan]")
    try:
        return TunnelManager(config).ensure(profile_name)
    except RuntimeError as e:
        raise click.ClickException(f"Could not start tunnel for '{profile_name}': {e}") from None


def _resolve_db(p: "ProfileConfig", profile_name: str) -> DatabaseConfig:
    """``[profiles.x.db]`` as configured, or read from the remote .env when its password is empty."""
    if p.db.password:
        return p.db
    from ..utils.keychain import prompt_for_credential

    console.print("[dim]db.password is empty: reading credentials from the remote .env...[/dim]")
    return resolve_db_credentials(p, password=prompt_for_credential(profile_name, p.user))


def _db_target(profile_name: str, *, no_tunnel: bool = False, port: int | None = None):
    """Everything a local DB client needs: ``(profile, database config, local port)``."""
    config = load_config()
    p = config.get_profile(profile_name)
    db = _resolve_db(p, profile_name)
    if port:
        local_port = port
    elif no_tunnel:
        local_port = db.port
    else:
        local_port = db_local_port(p, _tunnel_for(config, profile_name))
    return p, db, local_port


# ---------------------------------------------------------------------------
# spyro init
# ---------------------------------------------------------------------------


@click.command()
@click.option("--skip-deps", is_flag=True, help="Skip dependency audit")
def cmd_init(skip_deps: bool) -> None:
    """Bootstrap configuration and run toolchain audit."""
    console.print("[bold cyan]Spyro Init[/bold cyan]")

    from ..utils.paths import discover_config

    existing = discover_config()
    if existing:
        console.print(f"[yellow]Configuration already exists at {existing}[/yellow]")
        return

    path = generate_config()
    console.print(f"[green]Created {path}[/green]")

    if not skip_deps:
        console.print("\n[bold]Toolchain audit:[/bold]")
        _audit_deps()


def _audit_deps() -> None:
    """Check that required system tools are available."""
    tools = ["ssh", "scp", "ssh-keygen"]
    for tool in tools:
        found = shutil.which(tool)
        if found:
            console.print(f"  [green]✓[/green] {tool}: {found}")
        else:
            console.print(f"  [red]✗[/red] {tool}: not found")


# ---------------------------------------------------------------------------
# spyro up
# ---------------------------------------------------------------------------


@click.command()
@click.argument("profile", required=False)
@click.option("--no-daemon", is_flag=True, help="Run in the foreground (Ctrl+C stops it)")
def cmd_up(profile: str | None, no_daemon: bool) -> None:
    """Start tunnels for a profile (or every profile with forwarded_ports)."""
    config = load_config()
    manager = TunnelManager(config)

    if profile:
        profiles = [profile]
    else:
        profiles = [n for n in config.profile_names if config.profiles[n].forwarded_ports]
        if not profiles:
            console.print("[yellow]No profile has forwarded_ports configured[/yellow]")
            return

    failed = 0
    for name in profiles:
        console.print(f"[cyan]Starting tunnel: {name}[/cyan]")
        try:
            state = manager.start(
                name,
                foreground=no_daemon,
                on_ready=lambda st, n=name: _print_tunnel_info(n, st),
            )
            if not no_daemon:
                _print_tunnel_info(name, state)
        except (RuntimeError, SystemExit) as e:
            failed += 1
            console.print(Text(f"Failed to start '{name}': {e}", style="red"))
    if failed:
        raise SystemExit(1)


# ---------------------------------------------------------------------------
# spyro down
# ---------------------------------------------------------------------------


@click.command()
@click.argument("profile", required=False)
def cmd_down(profile: str | None) -> None:
    """Stop tunnels for a profile (or all if omitted)."""
    config = load_config()
    manager = TunnelManager(config)

    if profile:
        if manager.stop(profile):
            console.print(f"[green]Stopped tunnel: {profile}[/green]")
        else:
            console.print(f"[yellow]No active tunnel for '{profile}'[/yellow]")
    else:
        count = manager.stop_all()
        console.print(f"[green]Stopped {count} tunnel(s)[/green]")


# ---------------------------------------------------------------------------
# spyro status
# ---------------------------------------------------------------------------


@click.command()
@click.argument("profile", required=False)
@click.option("--json", "json_output", is_flag=True, help="Output as JSON")
def cmd_status(profile: str | None, json_output: bool) -> None:
    """Display health, active tunnels, and port mappings."""
    config = load_config()
    manager = TunnelManager(config)
    statuses = manager.status(profile)

    if not statuses:
        if json_output:
            _emit_json({"tunnels": [], "status": "no_tunnels"})
        else:
            console.print("[yellow]No tunnels configured[/yellow]")
        return

    if json_output:
        _emit_json({"tunnels": statuses})
        return

    table = Table(title="Spyro Tunnels")
    table.add_column("Profile", style="cyan")
    table.add_column("Status")
    table.add_column("PID")
    table.add_column("Ports")
    table.add_column("Started")

    for name, info in statuses.items():
        status_style = {
            "running": "green",
            "stopped": "red",
            "stale": "yellow",
        }.get(info["status"], "dim")

        ports = ", ".join(str(p) for p in info["forwarded_ports"]) or "—"

        table.add_row(
            name,
            f"[{status_style}]{info['status']}[/{status_style}]",
            str(info["pid"]) or "—",
            ports,
            info["started_at"][:19] if info["started_at"] else "—",
        )

    console.print(table)

def _show_log(path: Path, follow: bool) -> None:
    """Display a log file, optionally following."""
    if follow:
        try:
            subprocess.run(["tail", "-f", str(path)])
        except KeyboardInterrupt:
            pass
    else:
        try:
            lines = path.read_text().splitlines()
            for line in lines[-50:]:
                _remote(line)
        except FileNotFoundError:
            console.print(f"[red]Log file not found: {path}[/red]")


# ---------------------------------------------------------------------------
# Capistrano deployment detection


def _get_timeout(config: "SpyroConfig", cli_timeout: float | None, default: float) -> float:
    """Resolve timeout: CLI flag -> [defaults] command_timeout -> default.

    Raises click.BadParameter for invalid values.
    """
    if cli_timeout is not None:
        if cli_timeout <= 0:
            raise click.BadParameter("--timeout must be > 0")
        return cli_timeout
    defaults = config.global_settings.get("defaults", {})
    if isinstance(defaults, dict):
        ct = defaults.get("command_timeout")
        if ct is not None:
            if isinstance(ct, (int, float)) and ct > 0:
                return float(ct)
            raise click.BadParameter(
                f"[defaults] command_timeout must be a positive number, got {ct!r}"
            )
    return default


def _shell_path(path: str) -> str:
    """Quote *path* for a remote shell, keeping a leading ``~`` / ``~/`` expandable.

    ``shlex.quote("~/app")`` would make the tilde literal and ``cd`` would fail.
    """
    if path == "~":
        return '"$HOME"'
    if path.startswith("~/"):
        return '"$HOME"/' + safe_quote(path[2:])
    return safe_quote(path)


def _capistrano_cd(remote_path: str) -> str:
    """Build a ``cd`` fragment that enters the Capistrano ``current`` symlink if present.

    Returns a shell fragment like::

        cd /var/www/app && [ -L current ] && cd current

    Falls back to just ``cd /var/www/app`` when no symlink exists.
    """
    target = _shell_path(remote_path)
    return f"cd {target} && [ -L current ] && cd current || cd {target}"


def _shell_in_dir(path: str) -> str:
    """Remote command that starts the account's login shell inside *path*.

    A missing *path* does not end the session at a failed ``cd``: the shell
    starts in the home directory and says so. The script runs under ``sh -c`` so
    it parses the same whatever the account's login shell is (csh and fish reject
    ``${SHELL:-...}``). ``-l`` makes it a login shell, like a plain ssh session.
    """
    notice = safe_quote(f"spyro: {path} not found on the server; starting in your home directory")
    script = (
        f"cd {_shell_path(path)} 2>/dev/null || echo {notice} >&2; "
        'exec "${SHELL:-/bin/sh}" -l'
    )
    return f"sh -c {safe_quote(script)}"


def _resolve_remote(path: str, p: ProfileConfig, from_home: bool = False) -> str:
    """The remote side of a ``cp`` argument, with the ``:`` / ``profile:`` marker removed.

    Absolute (``/x``) and home (``~/x``) paths are left alone. A *relative* path
    is relative to the profile's ``remote_path`` when the profile sets one;
    with *from_home* (``--home``), or when it does not, it is relative to the
    login user's home directory, which is where scp starts.
    """
    path = path.lstrip(":")
    if ":" in path and not path.startswith("/"):  # legacy "profile:path"
        path = path.split(":", 1)[1]
    if path.startswith(("/", "~")) or from_home or not p.remote_path_set:
        return path
    return posixpath.join(p.remote_path, path)


# ---------------------------------------------------------------------------
# WordPress detection helpers
# ---------------------------------------------------------------------------


def _detect_wordpress(ssh_args: list[str], remote_path: str) -> dict[str, bool]:
    """Detect WordPress installation on remote server.

    Checks for wp-config.php, wp-content/, wp-includes/, and WP-CLI.
    """
    indicators = {
        "wp_config": False,
        "wp_content": False,
        "wp_includes": False,
        "wp_cli": False,
    }

    checks = [
        ("wp_config", f"test -f {remote_path}/wp-config.php"),
        ("wp_content", f"test -d {remote_path}/wp-content"),
        ("wp_includes", f"test -d {remote_path}/wp-includes"),
        ("wp_cli", 'which wp || test -f /usr/local/bin/wp || test -f /usr/bin/wp || test -f "$HOME/.local/bin/wp"'),
    ]

    for key, check_cmd in checks:
        cmd = ssh_args + [check_cmd]
        try:
            result = subprocess.run(cmd, capture_output=True, timeout=10)
            indicators[key] = result.returncode == 0
        except Exception:
            pass

    return indicators


# ---------------------------------------------------------------------------
# spyro doctor
# ---------------------------------------------------------------------------


@click.command()
@click.option("--json", "json_output", is_flag=True, help="Output as JSON")
def cmd_doctor(json_output: bool) -> None:
    """Run automated diagnostics."""
    issues: list[str] = []
    results: dict[str, list[dict]] = {}

    def _record(section: str, check: str, ok: bool, detail: str = "") -> None:
        results.setdefault(section, []).append({
            "check": check,
            "ok": ok,
            "detail": detail,
        })

    if not json_output:
        console.print("[bold cyan]Spyro Doctor[/bold cyan]\n")

    # 1. SSH connectivity
    if not json_output:
        console.print("[bold]1. SSH connectivity[/bold]")
    config = load_config()
    for name, profile in config.profiles.items():
        _open_master(profile, name)
        ssh_args = build_ssh_args(
            host=profile.host,
            user=profile.user,
            port=profile.port,
            key=profile.key,
        )
        ssh_args.extend(["-o", "ConnectTimeout=5", "echo", "spyro-ok"])

        try:
            result = subprocess.run(
                ssh_args,
                capture_output=True,
                timeout=10,
            )
            if result.returncode == 0 and "spyro-ok" in result.stdout.decode():
                if not json_output:
                    console.print(f"  [green]✓[/green] {name}: reachable")
                _record("ssh_connectivity", name, True)
            else:
                if not json_output:
                    console.print(f"  [red]✗[/red] {name}: connection failed")
                issues.append(f"SSH to {name} failed")
                _record("ssh_connectivity", name, False, "connection failed")
        except subprocess.TimeoutExpired:
            if not json_output:
                console.print(f"  [yellow]⚠[/yellow] {name}: timeout")
            issues.append(f"SSH to {name} timed out")
            _record("ssh_connectivity", name, False, "timeout")
        except FileNotFoundError:
            if not json_output:
                console.print(f"  [red]✗[/red] ssh not found")
            issues.append("ssh binary not found")
            _record("ssh_connectivity", "ssh_binary", False, "not found")
            break

    # 2. Remote path validity
    if not json_output:
        console.print("\n[bold]2. Remote path validity[/bold]")
    for name, profile in config.profiles.items():
        _open_master(profile, name)
        ssh_args = build_ssh_args(
            host=profile.host,
            user=profile.user,
            port=profile.port,
            key=profile.key,
        )
        ssh_args.extend(["test", "-d", profile.remote_path])

        try:
            result = subprocess.run(
                ssh_args,
                capture_output=True,
                timeout=10,
            )
            if result.returncode == 0:
                if not json_output:
                    console.print(f"  [green]✓[/green] {name}: {profile.remote_path} exists")
                _record("remote_path", name, True)
            else:
                if not json_output:
                    console.print(f"  [yellow]⚠[/yellow] {name}: {profile.remote_path} not found")
                issues.append(f"Remote path missing on {name}")
                _record("remote_path", name, False, "not found")
        except Exception:
            if not json_output:
                console.print(f"  [yellow]⚠[/yellow] {name}: could not verify")
            _record("remote_path", name, False, "could not verify")

    # 2.5 Deployment structure check (Capistrano symlink awareness)
    artisan_names = [n for n, p in config.profiles.items() if p.artisan]
    if artisan_names:
        if not json_output:
            console.print("\n[bold]   Deployment structure[/bold]")
        for name in artisan_names:
            p = config.profiles[name]
            _open_master(p, name)
            ssh_args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
            # Check if remote_path/current is a symlink
            check_cmd = f"test -L {safe_quote(p.remote_path)}/current"
            ssh_args_copy = list(ssh_args) + [check_cmd]
            try:
                result = subprocess.run(ssh_args_copy, capture_output=True, timeout=10)
                if result.returncode == 0:
                    if not json_output:
                        console.print(f"  [green]✓[/green] {name}: Capistrano 'current' symlink detected")
                    _record("deploy_structure", name, True, "capistrano symlink")
                else:
                    if not json_output:
                        console.print(f"  [dim]  ℹ[/dim] {name}: plain docroot (no 'current' symlink)")
                    _record("deploy_structure", name, False, "plain docroot")
            except Exception:
                _record("deploy_structure", name, False, "could not verify")

    # 3. Local port conflicts
    if not json_output:
        console.print("\n[bold]3. Local port conflicts[/bold]")
    from ..supervisor.tunnel import _port_available

    for name, profile in config.profiles.items():
        for port in profile.forwarded_ports:
            available = _port_available(port)
            if not json_output:
                if available:
                    console.print(f"  [green]✓[/green] Port {port}: available")
                else:
                    console.print(f"  [yellow]⚠[/yellow] Port {port}: in use")
                    issues.append(f"Port {port} conflict for {name}")
            _record("port_conflicts", f"{name}:{port}", available)

    # 4. Laravel artisan detection
    if not json_output:
        console.print("\n[bold]4. Laravel artisan detection[/bold]")
    for name, profile in config.profiles.items():
        if not profile.artisan:
            continue
        _open_master(profile, name)
        ssh_args = build_ssh_args(
            host=profile.host,
            user=profile.user,
            port=profile.port,
            key=profile.key,
        )
        # Found on a real server: the old check required a Capistrano `current`
        # symlink, so a plain Laravel directory was reported as "Artisan not found".
        check_cmd = f"{_capistrano_cd(profile.remote_path)} && test -f artisan"
        ssh_args.extend([check_cmd])

        try:
            result = subprocess.run(
                ssh_args,
                capture_output=True,
                timeout=10,
            )
            if result.returncode == 0:
                if not json_output:
                    console.print(f"  [green]✓[/green] {name}: artisan found")
                _record("artisan", name, True)
            else:
                if not json_output:
                    console.print(f"  [red]✗[/red] {name}: artisan not found")
                issues.append(f"Artisan not found on {name}")
                _record("artisan", name, False)
        except Exception:
            if not json_output:
                console.print(f"  [yellow]⚠[/yellow] {name}: could not verify")
            _record("artisan", name, False, "could not verify")

    # 5. WordPress detection
    wp_profiles = [n for n, p in config.profiles.items() if p.wordpress]
    if wp_profiles:
        if not json_output:
            console.print("\n[bold]5. WordPress detection[/bold]")
        for name in wp_profiles:
            profile = config.profiles[name]
            _open_master(profile, name)
            ssh_args = build_ssh_args(
                host=profile.host,
                user=profile.user,
                port=profile.port,
                key=profile.key,
            )
            indicators = _detect_wordpress(ssh_args, profile.remote_path)

            wp_ok = indicators["wp_config"]
            if not json_output:
                if wp_ok:
                    console.print(f"  [green]✓[/green] {name}: WordPress detected")
                    if indicators["wp_cli"]:
                        console.print(f"    [green]✓[/green] WP-CLI available")
                    else:
                        console.print(f"    [yellow]⚠[/yellow] WP-CLI not found")
                        issues.append(f"WP-CLI not found on {name}")
                else:
                    console.print(f"  [yellow]⚠[/yellow] {name}: WordPress not detected")
                    issues.append(f"WordPress not detected on {name} (wordpress=true in config)")
            _record("wordpress", name, wp_ok, str(indicators) if json_output else "")

    # 6. Remote service detection
    if not json_output:
        console.print("\n[bold]6. Remote services[/bold]")
    for name, profile in config.profiles.items():
        if not json_output:
            console.print(f"\n  [cyan]{name}[/cyan] ({profile.host})")
        try:
            _open_master(profile, name)
            services = detect_all_services(
                host=profile.host,
                user=profile.user,
                port=profile.port,
                key=profile.key,
            )
            for svc in services:
                if not json_output:
                    # summary/path/details come from the remote host: never markup
                    line = f"    {svc.icon} {escape(svc.summary)}"
                    if svc.path:
                        line += f" ({escape(svc.path)})"
                    console.print(line)
                    if svc.details:
                        for k, v in svc.details.items():
                            console.print(f"      {escape(k)}: {escape(v)}")
                _record("remote_services", f"{name}/{svc.summary}", True, str(svc.details) if json_output else "")
        except Exception as e:
            if not json_output:
                console.print(f"    [yellow]⚠ Service check interrupted: {escape(str(e))}[/yellow]")
            issues.append(f"Service check failed for {name}: {e}")
            _record("remote_services", name, False, str(e))

    if json_output:
        _emit_json({
            "sections": results,
            "issues": issues,
            "healthy": len(issues) == 0,
        })
        return

    console.print(f"\n[bold]Summary:[/bold] {len(issues)} issue(s) found")
    if issues:
        for issue in issues:
            console.print(f"  [red]•[/red] {issue}")
    else:
        console.print("  [green]All checks passed[/green]")


# ---------------------------------------------------------------------------
# spyro env pull
# ---------------------------------------------------------------------------


@click.command()
@click.option("--dest", default=".env.remote", help="Output file path")
@_profile_option
def cmd_pull_env(dest: str, profile: str) -> None:
    """Pull remote environment config to a local file."""
    config = load_config()
    p = config.get_profile(profile)

    from ..utils.keychain import prompt_for_credential

    ssh_pw = prompt_for_credential(profile, p.user)
    console.print(f"[cyan]Pulling .env from {p.host}...[/cyan]")

    for env_file in p.env_files:
        content = fetch_remote_file(p, f"{p.remote_path}/{env_file}", password=ssh_pw)
        if content:
            # Secrets: owner-only, even when the file already existed with looser modes
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(content)
            os.chmod(dest, 0o600)
            console.print(Text(f"Saved to {dest}", style="green"))
            return

    raise click.ClickException("Failed to pull environment config")


# ---------------------------------------------------------------------------
# spyro run
# ---------------------------------------------------------------------------


@click.command()
@click.option("--all", "run_all", is_flag=True, help="Run across all profiles")
@click.option("--profile", "-p", multiple=True, help="Specific profile(s)")
@click.option("--timeout", type=float, default=None, help="Command timeout in seconds (default: 60)")
@click.option("--chdir", "-C", is_flag=True, help="cd to remote_path before running command")
@click.argument("command")
def cmd_run(run_all: bool, profile: tuple[str, ...], timeout: float | None, chdir: bool, command: str) -> None:
    """Execute a shell command on remote server(s).

    The command runs as given by the SSH user's shell, so anything installed
    on the server works (``php``, ``python3``, ``node``, ``docker``, ...).
    It starts in the SSH home directory; ``-C`` first enters ``remote_path``
    (or its Capistrano ``current``). spyro never adds ``sudo`` to the command:
    write it yourself. On ``sudo = true`` profiles, an explicit sudo command gets
    a tty and automatic sudo-password handling. The remote exit status is spyro's exit status.

    Examples:

      spyro run 'python3 --version' -p staging

      spyro run -C 'php --ini' -p staging
    """
    config = load_config()

    if run_all:
        profiles = config.profile_names
    elif profile:
        profiles = list(profile)
    else:
        env_profile = os.environ.get("SPYRO_PROFILE", "")
        if not env_profile:
            raise click.UsageError("Specify --all, --profile, or set SPYRO_PROFILE")
        profiles = [n.strip() for n in env_profile.split(",") if n.strip()]

    failed = 0
    for name in profiles:
        p = config.get_profile(name)
        console.print(f"\n[bold cyan]=== {name} ===[/bold cyan]")

        # Optionally wrap command with cd to remote_path
        remote_cmd = f"{_capistrano_cd(p.remote_path)} && {command}" if chdir else command
        ec = _run_svc_cmd(
            name, remote_cmd, timeout=60.0, cli_timeout=timeout,
            escalate=p.sudo and _command_invokes_sudo(remote_cmd), exit_on_error=False,
        )
        failed = failed or ec  # every profile still runs; the first failure is the exit status
    _exit_with(failed)


# ---------------------------------------------------------------------------
# spyro artisan
# ---------------------------------------------------------------------------


@click.command(context_settings={"ignore_unknown_options": True})
@click.argument("cmd_args", nargs=-1)
@click.option("--no-escalate", is_flag=True, help="Run as the SSH user (no sudo or su)")
@click.option("--timeout", type=float, default=None, help="Command timeout in seconds (default: 60)")
@click.option("--profile", "-p", default=None, help="Profile name (auto-detects if only one exists)")
def cmd_artisan(cmd_args: tuple[str, ...], no_escalate: bool, timeout: float | None, profile: str | None) -> None:
    """Run Laravel Artisan commands on the remote host."""
    profile = resolve_profile(profile)

    if not cmd_args:
        raise click.UsageError("a command is required: spyro artisan <command> [--profile NAME]")

    config = load_config()
    p = config.get_profile(profile)
    if not p.artisan:
        raise click.ClickException(f"Profile '{profile}' is not configured for artisan")

    artisan_cmd = (
        f"{_capistrano_cd(p.remote_path)} && {_sudo_prefix(p, no_escalate)}"
        # Found on a real server: a mistyped command made Laravel ask "Did you
        # mean...?" on the remote tty and spyro sat there until the timeout.
        f"php artisan --no-interaction {' '.join(safe_quote(a) for a in cmd_args)}"
    )
    _run_svc_cmd(
        profile, artisan_cmd, timeout=60.0, cli_timeout=timeout,
        escalate=p.sudo and not no_escalate, prefix="",
    )


# ---------------------------------------------------------------------------
# spyro pin
# ---------------------------------------------------------------------------


@click.command()
@click.argument("local_path")
@click.argument("remote_path")
@_profile_option
@click.option("--framework", "-f", default="auto", help="Framework: auto, laravel, wordpress, node, python, or empty")
@click.option("--exclude", "-e", multiple=True, help="Additional glob patterns to exclude")
@click.option("--mkdir", is_flag=True, help="Create the remote folder now if it does not exist")
def cmd_pin(local_path: str, remote_path: str, profile: str, framework: str, exclude: tuple[str, ...], mkdir: bool) -> None:
    """Pin a local directory for automatic sync to remote server.

    `spyro sync` creates missing remote folders as files are uploaded; --mkdir
    creates the pinned folder straight away, so a wrong path or a permission
    problem shows up now instead of on the first save.
    """
    local = Path(local_path).resolve()
    if not local.is_dir():
        raise click.ClickException(f"Local path is not a directory: {local}")
    load_config().get_profile(profile)  # a pin for a misspelt profile would never sync

    detected = ""
    if framework == "auto":
        detected = detect_framework(local)
        if detected:
            console.print(f"[cyan]Detected framework: {detected}[/cyan]")

    pin = SyncPin(
        local_path=str(local),
        remote_path=remote_path,
        profile=profile,
        framework=detected if framework == "auto" else framework,
        exclude_files=list(exclude),
    )

    exclude_files, exclude_dirs = pin.get_all_excludes()
    console.print(f"[green]Pinned: {local} -> {remote_path}[/green]")
    console.print(f"  Profile: {profile}")
    console.print(f"  Framework: {pin.framework or 'none'}")
    console.print(f"  Excluded files: {len(exclude_files)} patterns")
    console.print(f"  Excluded dirs: {len(exclude_dirs)} patterns")

    if mkdir:
        # Fails (and saves no pin) when the SSH user may not create it.
        _run_svc_cmd(profile, f"mkdir -p {safe_quote(remote_path)}", timeout=15.0, escalate=False)
    add_pin(pin)
    console.print("[green]Pin saved. Use 'spyro sync' to start watching.[/green]")


# ---------------------------------------------------------------------------
# spyro unpin
# ---------------------------------------------------------------------------


@click.command()
@click.argument("local_path")
@_profile_option
def cmd_unpin(local_path: str, profile: str) -> None:
    """Remove a pinned sync directory."""
    local = str(Path(local_path).resolve())
    if not any(pin.local_path == local and pin.profile == profile for pin in load_pins()):
        raise click.ClickException(f"No pin for {local} on profile '{profile}'. See: spyro pins")
    remaining = remove_pin(local, profile)
    console.print(f"[green]Removed pin for {local} ({profile})[/green]")
    if remaining:
        console.print(f"  {len(remaining)} pin(s) remaining")


# ---------------------------------------------------------------------------
# spyro pins
# ---------------------------------------------------------------------------


@click.command()
@click.option("--json", "json_output", is_flag=True, help="Output as JSON")
def cmd_pins(json_output: bool) -> None:
    """List all pinned sync directories."""
    pins = load_pins()
    if not pins:
        if json_output:
            _emit_json({"pins": []})
        else:
            console.print("[yellow]No pinned directories. Use 'spyro pin' to add one.[/yellow]")
        return

    if json_output:
        pin_list = [
            {
                "local": p.local_path,
                "remote": p.remote_path,
                "profile": p.profile,
                "framework": p.framework or "",
            }
            for p in pins
        ]
        _emit_json({"pins": pin_list})
        return

    table = Table(title="Pinned Sync Directories")
    table.add_column("Local", style="cyan")
    table.add_column("Remote")
    table.add_column("Profile")
    table.add_column("Framework")

    for pin in pins:
        table.add_row(pin.local_path, pin.remote_path, pin.profile, pin.framework or "—")

    console.print(table)


# ---------------------------------------------------------------------------
# spyro sync (enhanced watch with exclusions)
# ---------------------------------------------------------------------------


def _run_sync_watch(
    profile: str,
    pins: list[SyncPin],
    dry_run: bool = False,
    stop: "threading.Event | None" = None,
    initial: bool = False,
    delete: bool = False,
) -> None:
    """Watch directory pins with watchdog and upload changed files.

    *initial* first uploads every file that is not excluded; *delete* also
    removes the remote copy of a file that is deleted locally.

    Watchdog calls the handler from its own thread, which must not fork PTYs or
    print: it only queues paths. This (main) thread drains the queue.
    """
    import queue
    import time

    try:
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer
    except ImportError:
        console.print("[red]watchdog not installed. Run: pip install watchdog[/red]")
        raise SystemExit(1)

    config = load_config()
    p = config.get_profile(profile)

    if not pins:
        console.print(f"[yellow]No pinned directories for profile '{profile}'[/yellow]")
        console.print("Use 'spyro pin <local> <remote> -p <profile>' to add one.")
        return

    console.print(f"[cyan]Syncing {len(pins)} pinned director(y/ies) for {profile}[/cyan]")
    for pin in pins:
        exclude_files, _ = pin.get_all_excludes()
        console.print(Text(f"  {pin.local_path} -> {pin.remote_path} ({len(exclude_files)} exclude patterns)"))

    if dry_run:
        console.print("\n[yellow]Dry run mode -- no files will be uploaded[/yellow]\n")

    changed: "queue.Queue[tuple[Path, SyncPin]]" = queue.Queue()

    class SyncHandler(FileSystemEventHandler):
        """Queue files that were created, modified or moved in.

        Not ``on_any_event``: "opened"/"closed"/"deleted" events would make every
        scp read of a file (an "opened" event on Linux) trigger another upload.
        """

        def _queue(self, path: str, is_directory: bool) -> None:
            if is_directory:
                return
            src = Path(path)
            for pin in pins:
                try:
                    src.relative_to(pin.local_path)
                except ValueError:
                    continue
                changed.put((src, pin))
                return

        def on_created(self, event: object) -> None:
            self._queue(event.src_path, event.is_directory)  # type: ignore[attr-defined]

        def on_modified(self, event: object) -> None:
            self._queue(event.src_path, event.is_directory)  # type: ignore[attr-defined]

        def on_moved(self, event: object) -> None:
            self._queue(event.dest_path, event.is_directory)  # type: ignore[attr-defined]
            if delete:  # the old name is gone
                self._queue(event.src_path, event.is_directory)  # type: ignore[attr-defined]

        def on_deleted(self, event: object) -> None:
            if delete:
                self._queue(event.src_path, event.is_directory)  # type: ignore[attr-defined]

    observer = Observer()
    for pin in pins:
        local = Path(pin.local_path)
        if local.exists():
            observer.schedule(SyncHandler(), str(local), recursive=True)
            console.print(Text(f"  Watching: {local}", style="dim"))

    from ..core.pty_engine import _scp_target
    from ..utils.keychain import prompt_for_credential

    ssh_pw = "" if dry_run else prompt_for_credential(profile, p.user)
    runner = PTYRunner()
    made_dirs: set[str] = set()
    for pin in pins:
        if _app_owner(p, pin.remote_path):
            console.print(Text(f"  New files in {pin.remote_path} will belong to {p.sudo_user}", style="dim"))
    by_root: dict[str, bool] = {}  # remote folder -> written through the root install

    def needs_root(remote_file: str) -> bool:
        """Inside the app (the app user must own it), or a folder the SSH user cannot write."""
        folder = posixpath.dirname(remote_file)
        if folder not in by_root:
            try:
                by_root[folder] = bool(_app_owner(p, remote_file)) or (p.sudo and _remote_copy_needs_sudo(
                    remote_file, "", p, runner, ssh_pw, source_is_target=True,
                ))
            except click.ClickException as e:  # a dropped connection must not end the watch
                console.print(Text(f"  {e.message}", style="red"))
                return False
        return by_root[folder]

    def upload(src: Path, pin: SyncPin) -> None:
        local_base = Path(pin.local_path)
        exclude_files, exclude_dirs = pin.get_all_excludes()
        rel = src.relative_to(local_base)
        if should_exclude(src, local_base, exclude_files, exclude_dirs, pin.include_patterns):
            if dry_run:
                console.print(Text(f"  Skipped (excluded): {rel}", style="dim"))
            return
        remote_file = f"{pin.remote_path.rstrip('/')}/{rel.as_posix()}"
        if not src.exists() and not src.is_symlink():
            # Gone locally. Excluded files never get here, so a remote .env is safe.
            if not delete:
                return
            if dry_run:
                console.print(Text(f"  Would delete: {rel}", style="yellow"))
                return
            rm = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
            rm_cmd = f"rm -f -- {safe_quote(remote_file)}"  # files only: never a directory tree
            creds: dict[str, object] = {}
            if needs_root(remote_file):
                rm.insert(1, "-t")
                rm_cmd, creds = _escalated(p, profile, "sudo " + rm_cmd)
            rm.append(rm_cmd)
            ok = runner.run(rm, password=ssh_pw, **creds, timeout=15.0) == 0
            console.print(Text(f"  {'Deleted' if ok else 'Failed to delete'}: {rel}", style="yellow" if ok else "red"))
            return
        if not src.is_file():  # a directory, or replaced before we got to it
            return
        if dry_run:
            console.print(Text(f"  Would sync: {rel}", style="green"))
            return

        remote_dir = posixpath.dirname(remote_file)
        if needs_root(remote_file):
            ec = _sudo_copy_to_remote(
                str(src), remote_file, False, profile, p, runner, ssh_pw, 60.0,
                mkdir_dir=remote_dir, owner=_app_owner(p, remote_file), quiet=True,
            )
            console.print(Text(f"  Synced: {rel}" if ec == 0 else f"  Failed: {rel} (exit code {ec})",
                               style="green" if ec == 0 else "red"))
            return
        if remote_dir not in made_dirs:
            mkdir = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
            mkdir.append(f"mkdir -p {safe_quote(remote_dir)}")
            why: list[str] = []
            if runner.run(mkdir, password=ssh_pw, on_output=why.append, timeout=15.0) != 0:
                reason = " ".join(w.strip() for w in why if w.strip())
                console.print(Text(f"  Failed: {rel} (cannot create {remote_dir}{': ' + reason if reason else ''})", style="red"))
                return
            made_dirs.add(remote_dir)

        scp_args = build_scp_args(
            src=str(src), dest=_scp_target(remote_file, p.host, p.user),
            host=p.host, user=p.user, port=p.port, key=p.key, recursive=False,
        )
        ec = runner.run(scp_args, password=ssh_pw, timeout=60.0)
        if ec == 0:
            console.print(Text(f"  Synced: {rel}", style="green"))
        else:
            console.print(Text(f"  Failed: {rel} (exit code {ec})", style="red"))

    observer.start()  # before the initial pass, so a save made during it is not missed
    if initial:
        # ponytail: one scp per file; fine for a theme or an app's source, slow for
        # thousands of files (use `spyro cp -r` for those, or add rsync here).
        console.print("[cyan]Uploading existing files...[/cyan]")
        for pin in pins:
            base = Path(pin.local_path)
            exclude_files, exclude_dirs = pin.get_all_excludes()
            for root, dirs, files in os.walk(base):
                # prune excluded directories instead of walking node_modules/, vendor/, .git/
                dirs[:] = sorted(
                    d for d in dirs
                    if not should_exclude(Path(root, d, "_"), base, set(), exclude_dirs, pin.include_patterns)
                )
                for name in sorted(files):
                    upload(Path(root, name), pin)
    console.print("\n[cyan]Syncing... (Ctrl+C to stop)[/cyan]\n")
    # Trailing-edge debounce: a file is uploaded once it has been quiet for
    # SETTLE seconds, so a formatter rewriting it right after a save is picked
    # up (a leading-edge debounce would upload the first write and drop the last).
    settle = 0.3
    pending: dict[Path, tuple[SyncPin, float]] = {}
    try:
        while not (stop and stop.is_set()):
            try:
                src, pin = changed.get(timeout=0.1)
                pending[src] = (pin, time.monotonic())
                continue
            except queue.Empty:
                pass
            now = time.monotonic()
            for src in [p_ for p_, (_, t) in pending.items() if now - t >= settle]:
                upload(src, pending.pop(src)[0])
    except KeyboardInterrupt:
        pass
    finally:
        observer.stop()
        observer.join()


@click.command()
@_profile_option
@click.option("--dry-run", is_flag=True, help="Show what would be synced without uploading")
@click.option("--initial", is_flag=True, help="First upload every file that is not excluded, then watch")
@click.option("--delete", is_flag=True, help="Also delete the remote file when a file is deleted locally")
def cmd_sync(profile: str, dry_run: bool, initial: bool, delete: bool) -> None:
    """Watch pinned directories and auto-sync to remote server.

    By default only files that change while it runs are uploaded, and nothing
    is ever deleted on the server. Excluded files (.env, wp-config.php, ...)
    are never uploaded or deleted.

    Inside the profile's remote_path, new files and folders are given to the
    profile's sudo_user (the app user). On sudo-enabled profiles a folder the
    SSH user cannot write is written by root.
    """
    all_pins = load_pins()
    pins = [pin for pin in all_pins if pin.profile == profile]
    _run_sync_watch(profile, pins, dry_run=dry_run, initial=initial, delete=delete)

# ---------------------------------------------------------------------------
# spyro wp
# ---------------------------------------------------------------------------


_WP_PHAR_URL = "https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar"  # the official build


def _wp_lookup(system_wide: bool) -> str:
    """Shell that sets ``"$@"`` to the WP-CLI invocation on the server, installing WP-CLI when missing.

    Runs in the same SSH session as the command (a separate lookup would be a
    plain ssh that cannot answer a password prompt). The two places spyro
    installs to are checked first, then PATH (as the SSH user: sudo's
    secure_path often lacks /usr/local/bin). Unlike artisan, WP-CLI is not part
    of the project, so a server may well not have it: it is then downloaded and
    installed to /usr/local/bin/wp (*system_wide*: the profile escalates, and
    sudo_user must be able to run it) or to ~/.local/bin/wp (no root needed:
    shared hosting).

    Hosting panels keep PHP out of a non-login shell's PATH (cPanel ea-php,
    CloudLinux/hPanel alt-php, LiteSpeed/CyberPanel lsphp, Plesk); the newest
    one found is then used to run WP-CLI explicitly.
    """
    install = (
        'sudo cp "$tmp" /usr/local/bin/wp && sudo chmod 755 /usr/local/bin/wp && wp=/usr/local/bin/wp' if system_wide else
        'mkdir -p "$HOME/.local/bin" && cp "$tmp" "$HOME/.local/bin/wp" && chmod 755 "$HOME/.local/bin/wp" '
        '&& wp=$HOME/.local/bin/wp'
    )
    # Found on a real server: with sudo_user, a copy in the SSH user's home is
    # one the site user cannot read ("Could not open input file").
    skip_home = 'case $c in "$HOME"/*) continue;; esac; ' if system_wide else ""
    return f"""{{
wp=; php=$(command -v php); set --
for c in /usr/local/bin/wp "$HOME/.local/bin/wp" "$(command -v wp)" /usr/bin/wp "$HOME/bin/wp"; do
  {skip_home}if [ -n "$c" ] && [ -x "$c" ]; then wp=$c; break; fi
done
if [ -z "$php" ]; then
  for c in /usr/local/bin/php /opt/plesk/php/*/bin/php /usr/local/lsws/lsphp*/bin/php /opt/alt/php[0-9]*/usr/bin/php /opt/cpanel/ea-php*/root/usr/bin/php; do
    if [ -x "$c" ]; then php=$c; fi
  done
  if [ -z "$php" ]; then echo "spyro: PHP was not found on this server; WP-CLI needs it."; exit 127; fi
  set -- "$php"
fi
if [ -z "$wp" ]; then
  echo "spyro: WP-CLI is not installed on this server; installing it..."
  tmp=$(mktemp) && {{ curl -fsSL -o "$tmp" {_WP_PHAR_URL} || wget -qO "$tmp" {_WP_PHAR_URL}; }} \
    && "$php" "$tmp" cli version --allow-root >/dev/null && {install}
  rm -f "$tmp"
  if [ -n "$wp" ]; then echo "spyro: installed WP-CLI at $wp"; else
    echo "spyro: could not install WP-CLI (the server needs curl or wget, and internet access). Install it yourself and set wp_cli_path on the profile."
    exit 127
  fi
fi
set -- "$@" "$wp"
}}"""


@click.command(context_settings={"ignore_unknown_options": True})
@click.argument("cmd_args", nargs=-1)
@click.option("--no-escalate", is_flag=True, help="Run as the SSH user (no sudo or su)")
@click.option("--timeout", type=float, default=None, help="Command timeout in seconds (default: 60)")
@click.option("--profile", "-p", default=None, help="Profile name (auto-detects if only one exists)")
def cmd_wp(cmd_args: tuple[str, ...], no_escalate: bool, timeout: float | None, profile: str | None) -> None:
    """Run WP-CLI commands on the remote host.

    Everything after `wp` is passed to WP-CLI as written, flags included:

      spyro wp plugin list --status=active -p staging

      spyro wp search-replace old.example.com new.example.com --dry-run -p staging
    """
    profile = resolve_profile(profile)

    if not cmd_args:
        raise click.UsageError("a command is required: spyro wp <command> [--profile NAME]")

    config = load_config()
    p = config.get_profile(profile)

    if not p.wordpress:
        raise click.ClickException(f"Profile '{profile}' is not configured for WordPress")

    if p.sudo and not p.sudo_user and not no_escalate and "--allow-root" not in cmd_args:
        # WP-CLI refuses to run as root; say how to fix it in spyro terms, before connecting.
        raise click.ClickException(
            f"Profile '{profile}' would run WP-CLI as root, which WP-CLI refuses. Set sudo_user to the "
            f"user that owns the site (e.g. sudo_user = \"www-data\"), pass --no-escalate to run as "
            f"{p.user}, or add --allow-root to run as root anyway."
        )

    wp_bin = safe_quote(p.wp_cli_path) if p.wp_cli_path else '"$@"'
    lookup = "" if p.wp_cli_path else f"{_wp_lookup(p.sudo and not no_escalate)} && "
    wp_cmd = (
        f"{_capistrano_cd(p.remote_path)} && {lookup}{_sudo_prefix(p, no_escalate)}"
        f"{wp_bin} {' '.join(safe_quote(a) for a in cmd_args)}"
    )
    _run_svc_cmd(
        profile, wp_cmd, timeout=60.0, cli_timeout=timeout,
        escalate=p.sudo and not no_escalate, prefix="",
    )


# ---------------------------------------------------------------------------
# spyro cp
# ---------------------------------------------------------------------------


def _is_local_path(path: str) -> bool:
    """Check if a path is local (not a remote scp-style path).

    A path starting with ':' is always treated as remote.
    Everything else is treated as local — absolute paths (``/...``),
    home-relative (``~/...``), explicit relative (``./...``,
    ``../...``), and bare relative paths (``dir/file.php``).
    """
    if path.startswith(":"):
        return False
    return True


def _command_invokes_sudo(command: str) -> bool:
    """Return whether sudo appears as a shell command, not merely as argument text."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()")
        lexer.whitespace_split = True
        expect_command = True
        for token in lexer:
            if token in {";", "&", "&&", "|", "||", "(", ")"}:
                expect_command = True
            elif expect_command:
                if "=" in token and token.split("=", 1)[0].isidentifier():
                    continue
                if token in {"env", "command", "exec", "nohup"}:
                    continue
                if token == "sudo":
                    return True
                expect_command = False
    except ValueError:
        return False
    return False


def _remote_copy_needs_sudo(
    remote_dest: str, source_name: str, p: "ProfileConfig", runner: PTYRunner, ssh_pw: str,
    source_is_target: bool = False,
) -> bool:
    """Check remote write permission without attempting the copy."""
    if source_is_target:
        command = f"target={_shell_path(remote_dest)}; "
    else:
        target = f"{_shell_path(remote_dest).rstrip('/')}/{safe_quote(source_name)}"
        command = (
            f"if [ -d {_shell_path(remote_dest)} ]; then target={target}; "
            f"else target={_shell_path(remote_dest)}; fi; "
        )
    command += (
        'parent=$(dirname -- "$target"); '
        # A folder that is merely missing is not "protected": judge by the
        # nearest ancestor that exists (it is the one mkdir would write to).
        'while [ ! -e "$parent" ] && [ "$parent" != / ] && [ "$parent" != . ]; '
        'do parent=$(dirname -- "$parent"); done; '
        'if [ -e "$target" ]; then '
        '[ -w "$target" ] && [ -w "$parent" ]; '
        'else [ -w "$parent" ]; fi; '
        'if [ $? -eq 0 ]; then exit 0; else exit 42; fi'
    )
    args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    args.append(command)
    result = runner.run(args, password=ssh_pw, timeout=10)
    if result == 42:
        return True
    if result == 124:
        raise click.ClickException("Remote permission check timed out after 10s")
    if result != 0:
        raise click.ClickException(f"Remote permission check failed (exit code: {result})")
    return False


def _confirm_sudo_copy() -> bool:
    console.print(
        "[yellow]Protected remote destination; Spyro will copy via sudo in 3 seconds. "
        "Press Ctrl-C to cancel.[/yellow]"
    )
    try:
        time.sleep(3)
    except KeyboardInterrupt:
        console.print("[yellow]Automatic sudo copy cancelled.[/yellow]")
        return False
    return True


def _app_owner(p: "ProfileConfig", remote_dest: str) -> str:
    """The app user (``sudo_user``) when *remote_dest* is inside the app, else ``""``.

    Only inside ``remote_path``: a config file copied to /etc must not be handed
    to the web user. Nothing to do when the login user already is the app user.
    """
    if not (p.sudo and p.sudo_user) or p.sudo_user == p.user:
        return ""
    dest, app = posixpath.normpath(remote_dest), posixpath.normpath(p.remote_path)
    return p.sudo_user if dest == app or dest.startswith(app.rstrip("/") + "/") else ""


# The root half of an escalated copy: put the staged SRC at DEST like `cp -R`,
# then give what was *created* (folders included) to OWNER. A file that already
# existed is overwritten in place and keeps its owner and mode.
# ponytail: one chown per new path, and names with a newline are not handled;
# switch to `find -print0 | xargs -0` if a huge first upload gets slow.
_CP_INSTALL = r'''set -eu
src=$1 dest=$2 owner=$3 mk=$4
new=$(mktemp); trap 'rm -f "$new"' EXIT
if [ -n "$mk" ]; then
  d=$mk
  while [ ! -e "$d" ]; do printf '%s\n' "$d" >>"$new"; d=$(dirname -- "$d"); done
  mkdir -p -- "$mk"
fi
if [ -d "$dest" ]; then target=${dest%/}/$(basename -- "$src"); else target=$dest; fi
if [ -d "$src" ]; then (cd "$src" && find .); else echo .; fi | while IFS= read -r f; do
  t=$target${f#.}
  [ -e "$t" ] || [ -L "$t" ] || printf '%s\n' "$t"
done >>"$new"
cp -R -- "$src" "$dest"
[ -n "$owner" ] || exit 0
while IFS= read -r t; do chown -h -- "$owner" "$t"; done <"$new"
'''


def _sudo_copy_to_remote(
    src: str, remote_dest: str, recursive: bool, profile_name: str,
    p: "ProfileConfig", runner: PTYRunner, ssh_pw: str, timeout: float,
    mkdir_dir: str = "", owner: str = "", quiet: bool = False,
) -> int:
    """Stage with SCP as the SSH user, then install at the target using root.

    *mkdir_dir* is created first when given; *owner* (see ``_app_owner``) gets
    everything the install creates. *quiet* drops scp's progress line (callers
    that print their own one-line result).
    """
    from ..core.pty_engine import _scp_target

    stage = f"/tmp/spyro-cp-{os.getpid()}-{uuid.uuid4().hex}"
    stage_source = posixpath.join(stage, posixpath.basename(src.rstrip("/")))
    ssh_args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    ssh_args.append(f"mkdir -m 700 -- {safe_quote(stage)}")
    if runner.run(ssh_args, password=ssh_pw, timeout=10) != 0:
        console.print(f"[red]  [{profile_name}] Could not create secure staging directory[/red]")
        return 1

    scp_args = build_scp_args(
        src=src,
        dest=_scp_target(stage + "/", p.host, p.user),
        host=p.host,
        user=p.user,
        port=p.port,
        key=p.key,
        recursive=recursive,
    )
    if runner.run(
        scp_args, password=ssh_pw,
        on_output=None if quiet else lambda line: _remote(line, f"  [{profile_name}] "), timeout=timeout,
    ) != 0:
        cleanup = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
        cleanup.append(f"rm -rf -- {safe_quote(stage)}")
        runner.run(cleanup, password=ssh_pw, timeout=10)
        return 1

    # `owner:` is the user plus that user's login group.
    install = (
        f"sudo sh -c {safe_quote(_CP_INSTALL)} sh {safe_quote(stage_source)} {_shell_path(remote_dest)} "
        f"{safe_quote(owner + ':' if owner else '')} {_shell_path(mkdir_dir)}; "
        f"result=$?; rm -rf -- {safe_quote(stage)}; exit $result"
    )
    install, creds = _escalated(p, profile_name, install)
    sudo_args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    sudo_args.insert(1, "-t")
    sudo_args.append(install)
    return runner.run(
        sudo_args, password=ssh_pw, **creds,
        on_output=lambda line: _remote(line, f"  [{profile_name}] "), timeout=timeout,
    )


def _copy_to_profile(
    src: str,
    dest: str,
    recursive: bool,
    profile_name: str,
    parents: bool = False,
    timeout: float = 120.0,
    from_home: bool = False,
    mkdir: bool = False,
) -> int:
    """Copy files to/from a single profile. Returns exit code.

    *mkdir* creates the destination folder when it is missing (DEST itself when
    it ends in "/", else its parent); *parents* also re-creates SRC's path under it.

    Relative remote paths are relative to the profile's remote_path (when it
    sets one), or to the login user's home directory with from_home.
    """
    config = load_config()
    p = config.get_profile(profile_name)
    runner = PTYRunner()
    src_is_local = _is_local_path(src)

    from ..utils.keychain import prompt_for_credential
    from ..core.pty_engine import _scp_target

    ssh_pw = prompt_for_credential(profile_name, p.user)

    if src_is_local:
        resolved_src = str(Path(src).expanduser().resolve())
        remote_dest = _resolve_remote(dest, p, from_home)
        if parents:
            remote_dest = remote_dest.rstrip("/") + "/" + src

        # Inside the app the file must end up the app user's, which only the
        # root install can do: no need to ask whether the SSH user could write.
        owner = _app_owner(p, remote_dest)
        needs_sudo = bool(owner) or (p.sudo and _remote_copy_needs_sudo(
            remote_dest, posixpath.basename(resolved_src.rstrip("/")), p, runner, ssh_pw,
            source_is_target=parents,
        ))
        shown_src, shown_dest = src, remote_dest
        console.print(Text(f"[{profile_name}] Copying {shown_src} -> {shown_dest}...", style="cyan"))
        if needs_sudo:
            if owner:
                console.print(Text(f"  [{profile_name}] New files will belong to {owner}", style="dim"))
            elif not _confirm_sudo_copy():  # an unrequested root write: leave time to cancel
                return 130
            exit_code = _sudo_copy_to_remote(
                resolved_src, remote_dest, recursive, profile_name, p, runner, ssh_pw, timeout,
                mkdir_dir=posixpath.dirname(remote_dest) if parents or mkdir else "", owner=owner,
            )
            shown_src, shown_dest = src, remote_dest
        else:
            if parents or mkdir:
                remote_parent = posixpath.dirname(remote_dest)
                mkdir_ssh = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
                mkdir_ssh.append(f"mkdir -p {_shell_path(remote_parent)}")
                if runner.run(mkdir_ssh, password=ssh_pw, timeout=10) != 0:
                    console.print(f"[red]  [{profile_name}] Could not create {remote_parent} on the remote[/red]")
                    return 1
            scp_args = build_scp_args(
                src=resolved_src,
                dest=_scp_target(remote_dest, p.host, p.user),
                host=p.host,
                user=p.user,
                port=p.port,
                key=p.key,
                recursive=recursive,
            )
            shown_src, shown_dest = src, remote_dest
            exit_code = runner.run(
                scp_args,
                password=ssh_pw,
                on_output=lambda line: _remote(line, f"  [{profile_name}] "),
                timeout=timeout,
            )
    else:
        remote_src = _resolve_remote(src, p, from_home)
        resolved_dest = str(Path(dest).expanduser().resolve())
        scp_args = build_scp_args(
            src=_scp_target(remote_src, p.host, p.user),
            dest=resolved_dest,
            host=p.host,
            user=p.user,
            port=p.port,
            key=p.key,
            recursive=recursive,
        )
        shown_src, shown_dest = remote_src, dest
        console.print(Text(f"[{profile_name}] Copying {shown_src} -> {shown_dest}...", style="cyan"))
        exit_code = runner.run(
            scp_args,
            password=ssh_pw,
            on_output=lambda line: _remote(line, f"  [{profile_name}] "),
            timeout=timeout,
        )

    if exit_code == 0:
        console.print(Text(f"  [{profile_name}] Copy complete", style="green"))
    elif exit_code == 124:
        console.print(Text(
            f"  [{profile_name}] Copy timed out after {timeout:g}s and may be incomplete; "
            f"raise the limit with --timeout", style="red"))
    else:
        console.print(Text(f"  [{profile_name}] Copy failed (exit code: {exit_code})", style="red"))
        if src_is_local and not (mkdir or parents):
            console.print(Text(f"  [{profile_name}] If the remote folder does not exist, add --mkdir to create it", style="yellow"))
    return exit_code


@click.command()
@click.argument("src")
@click.argument("dest")
@click.option("--recursive", "-r", is_flag=True, help="Copy directories")
@click.option("--mkdir", is_flag=True, help="Create the remote destination folder if it does not exist")
@click.option("--parents", is_flag=True, help="Re-create SRC's relative path under DEST (like `cp --parents`)")
@click.option("--profile", "-p", multiple=True, default=None, help="Profile name (can be used multiple times)")
@click.option("--all", "all_profiles", is_flag=True, help="Copy to all profiles")
@click.option("--except", "except_profiles", default="", help="Comma-separated profiles to exclude when using --all")
@click.option("--timeout", type=float, default=None, help="Per-profile transfer timeout in seconds (default: 120)")
@click.option(
    "--home", "--root", "from_home", is_flag=True,
    help="Resolve relative remote paths from your home directory instead of the profile's remote_path",
)
def cmd_cp(src: str, dest: str, recursive: bool, mkdir: bool, parents: bool, profile: tuple[str, ...] | None, all_profiles: bool, except_profiles: str, timeout: float | None, from_home: bool) -> None:
    """Securely copy files with auto-sudo escalation.

    Inside the profile's remote_path, new files and folders are given to the
    profile's sudo_user (the app user): they are staged with SCP and installed
    by root. A file that already exists is overwritten in place and keeps its
    owner and mode.

    Elsewhere, local-to-remote copies on sudo-enabled profiles check destination
    permissions. Protected paths are announced, wait three seconds for Ctrl-C
    cancellation, then are installed by root; newly created files are root-owned.

    A remote path is marked with a leading ':'. Absolute (/x) and home (~/x)
    remote paths are used as given. A relative one (:.env, :storage/) starts in
    the profile's remote_path when spyro.toml sets one; --home starts it in your
    home directory instead.

    Supports copying to one or multiple profiles:

    \b
      spyro cp .env :.env -p staging               # <remote_path>/.env
      spyro cp .env :.env -p staging --home        # ~/.env
      spyro cp file.txt /remote/ -p staging        # absolute: unchanged
      spyro cp file.txt :sub/ --all
      spyro cp app.conf /etc/myapp/conf.d/ --mkdir -p staging   # folder is created
      spyro cp file.txt /remote/ --all --except ird-server,production
      spyro cp file.txt /remote/ -p staging -p dev
    """
    config = load_config()

    # Resolve target profiles
    if all_profiles:
        targets = config.profile_names
        if except_profiles:
            exclusions = {n.strip() for n in except_profiles.split(",") if n.strip()}
            targets = [n for n in targets if n not in exclusions]
            if exclusions:
                console.print(f"  Excluding: {', '.join(sorted(exclusions))}")
    elif profile:
        # Split each -p value on commas so "-p staging,dev" works
        targets = []
        for p in profile:
            targets.extend(n.strip() for n in p.split(",") if n.strip())
    else:
        env_profile = os.environ.get("SPYRO_PROFILE", "")
        if env_profile:
            targets = [n.strip() for n in env_profile.split(",") if n.strip()]
        else:
            console.print("[red]Specify at least one --profile/-p, --all, or set SPYRO_PROFILE[/red]")
            raise SystemExit(1)

    if not targets:
        console.print("[red]No profiles matched[/red]")
        raise SystemExit(1)

    console.print(Text(f"Copying to {len(targets)} profile(s): {', '.join(targets)}\n", style="bold cyan"))

    resolved_timeout = _get_timeout(config, timeout, 120.0)
    results: dict[str, int] = {}
    for name in targets:
        ec = _copy_to_profile(src, dest, recursive, name, parents=parents, timeout=resolved_timeout, from_home=from_home, mkdir=mkdir)
        results[name] = ec

    # Summary
    successes = [n for n, ec in results.items() if ec == 0]
    failures = [n for n, ec in results.items() if ec != 0]
    if successes:
        console.print(f"\n[green]✓ Succeeded: {len(successes)} profile(s)[/green]")
    if failures:
        console.print(Text(f"\n✗ Failed: {len(failures)} profile(s) — {', '.join(failures)}", style="red"))
        raise SystemExit(1)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _print_tunnel_info(name: str, state: object) -> None:
    """Print tunnel connection info."""
    console.print(f"  [green]✓[/green] {name}: PID {state.pid}")
    for port in state.forwarded_ports:
        console.print(f"    localhost:{port}")


# ---------------------------------------------------------------------------
# spyro auth — Keychain credential management
# ---------------------------------------------------------------------------


@click.group()
def cmd_auth() -> None:
    """Manage stored credentials (macOS Keychain / Linux Secret Service)."""


@cmd_auth.command("set")  # not `def set`: that would shadow the builtin for this whole module
@_profile_option
@click.option("--password", "-w", default="", help="Password (omit to prompt)")
@click.option("--force", "-f", is_flag=True, help="Overwrite without prompting")
@click.option("--su", "su", is_flag=True, help="Store the root password of a `su = true` profile")
def set_credential(profile: str, password: str, force: bool, su: bool) -> None:
    """Store a credential in the OS keychain.

    One password per profile — used for both SSH and sudo. A `su = true`
    profile has a second one, the root password that `su` asks for: store it
    with --su.
    If --password is omitted, you'll be prompted securely (no echo).
    """
    import getpass
    from ..utils.keychain import SU_ACCOUNT, store_credential, get_credential

    # Load profile to get username
    config = load_config()
    try:
        p = config.get_profile(profile)
        username = p.user
    except Exception:
        username = profile
    if su:
        username = SU_ACCOUNT

    # Check existing
    existing = get_credential(profile, username)
    if existing and not force:
        console.print(f"[yellow]  Credential for {username}@{profile} already exists[/yellow]")
        if not click.confirm(f"  Overwrite?"):
            return

    pw = password or getpass.getpass(f"  password for {username}@{profile}: ")
    if not pw:
        console.print(f"  [red]No password provided, skipping[/red]")
        raise SystemExit(1)

    if store_credential(profile, username, pw):
        console.print(f"[green]  ✓ Credential stored for {username}@{profile}[/green]")
    else:
        console.print(f"[red]  ✗ Failed to store credential[/red]")


@cmd_auth.command()
@_profile_option
@click.option("--su", "su", is_flag=True, help="Remove the root password of a `su = true` profile")
def delete(profile: str, su: bool) -> None:
    """Remove stored credentials from the OS keychain."""
    from ..utils.keychain import SU_ACCOUNT, delete_credential, get_credential

    config = load_config()
    try:
        p = config.get_profile(profile)
        username = p.user
    except Exception:
        username = profile
    if su:
        username = SU_ACCOUNT

    if get_credential(profile, username):
        if delete_credential(profile, username):
            console.print(f"[green]  ✓ Credential deleted for {username}@{profile}[/green]")
        else:
            console.print(f"[red]  ✗ Failed to delete credential[/red]")
    else:
        console.print(f"  [yellow]No credential found for {username}@{profile}[/yellow]")


@cmd_auth.command("list")
def list_credentials() -> None:
    """Show which credentials are stored in the keychain."""
    from ..utils.keychain import SERVICE_NAME
    import keyring

    try:
        # Keyring backends don't support listing passwords directly,
        # so scan known patterns from config if available
        config = load_config()
        from ..utils.keychain import SU_ACCOUNT

        profiles = [(name, config.get_profile(name).user) for name in config.profile_names]
        profiles += [(name, SU_ACCOUNT) for name in config.profile_names if config.get_profile(name).su]
    except Exception:
        profiles = []

    found = False

    if profiles:
        from ..utils.keychain import get_credential

        for name, username in profiles:
            pw = get_credential(name, username)
            if pw is not None:
                console.print(Text(f"  ✓ {name}: {username} (password stored, {len(pw)} characters)"))
                found = True

    if not found:
        console.print("[yellow]No credentials stored.[/yellow]")
        if not profiles:
            console.print("[yellow]No spyro.toml found. Run 'spyro auth set -p <profile>' after creating one.[/yellow]")
        else:
            console.print("[yellow]Use: spyro auth set -p <profile>[/yellow]")


# ---------------------------------------------------------------------------
# spyro supervisor — Supervisor process management
# ---------------------------------------------------------------------------



def _run_svc_cmd(
    profile: str,
    cmd: str,
    timeout: float | None = 30.0,
    cli_timeout: float | None = None,
    show_exit_code: bool = True,
    escalate: bool | None = None,
    prefix: str = "  ",
    exit_on_error: bool = True,
) -> int:
    """Run *cmd* on a profile's server through the PTY engine and print its output.

    *timeout* ``None`` means "until it exits" (``logs -f``). *escalate* says
    whether the command will use sudo (allocates a remote tty so sudo can
    prompt); ``None`` keeps the service-command rule: the profile's ``sudo``.

    A non-zero remote exit status ends spyro with that status unless
    *exit_on_error* is False (callers that retry, aggregate or clean up).
    """
    config = load_config()
    p = config.get_profile(profile)
    resolved = None if timeout is None else _get_timeout(config, cli_timeout, timeout)

    if escalate is None:
        if not p.sudo and "sudo" in cmd:
            console.print(f"[red]  ✗ User '{p.user}' does not have sudo access on {profile}[/red]")
            console.print("[yellow]  Set sudo = true in your spyro.toml for this profile[/yellow]")
            if exit_on_error:
                raise SystemExit(1)
            return 1
        escalate = p.sudo
        # Found on a real Debian server: `spyro nginx version` said "command not
        # found". Server daemons live in sbin, which a non-login SSH PATH lacks.
        cmd = 'PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; ' + cmd

    ssh_args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    creds: dict[str, object] = {"sudo_password": ""}
    if escalate:
        ssh_args.insert(1, "-t")
        cmd, creds = _escalated(p, profile, cmd)
    ssh_args.append(cmd)

    from ..utils.keychain import prompt_for_credential

    ssh_pw = prompt_for_credential(profile, p.user)

    ec = PTYRunner().run(
        ssh_args, password=ssh_pw, **creds,
        on_output=lambda line: _remote(line, prefix), timeout=resolved,
    )
    if show_exit_code:
        _report_exit(ec, resolved, prefix)
    if exit_on_error:
        _exit_with(ec)
    return ec

@click.group()
def cmd_supervisor() -> None:
    """Manage Supervisor processes on remote server."""


@cmd_supervisor.command()
@_profile_option
def status(profile: str) -> None:
    """Show Supervisor process status."""
    _run_svc_cmd(profile, "sudo supervisorctl status")


@cmd_supervisor.command()
@click.argument("process", default="all")
@_profile_option
@click.option("--timeout", type=float, default=None, help="Timeout in seconds (default: 60)")
def restart(profile: str, process: str, timeout: float | None) -> None:
    """Restart Supervisor process(es). Default: all."""
    _run_svc_cmd(profile, f"sudo supervisorctl restart {safe_quote(process)}", timeout=60, cli_timeout=timeout)


@cmd_supervisor.command()
@click.argument("process")
@_profile_option
def start(profile: str, process: str) -> None:
    """Start a Supervisor process."""
    _run_svc_cmd(profile, f"sudo supervisorctl start {safe_quote(process)}")


@cmd_supervisor.command()
@click.argument("process")
@_profile_option
def stop(profile: str, process: str) -> None:
    """Stop a Supervisor process."""
    _run_svc_cmd(profile, f"sudo supervisorctl stop {safe_quote(process)}")


@cmd_supervisor.command()
@click.argument("process")
@_profile_option
@click.option("--lines", "-n", default=50, help="Number of lines to tail")
def tail(profile: str, process: str, lines: int) -> None:
    """Tail Supervisor process stderr log."""
    _run_svc_cmd(profile, f"sudo supervisorctl tail -{int(lines)} {safe_quote(process)} 2>/dev/null || sudo supervisorctl tail {safe_quote(process)}")

# ---------------------------------------------------------------------------
# spyro redis — Redis CLI wrapper
# ---------------------------------------------------------------------------


@click.group()
def cmd_redis() -> None:
    """Run Redis commands on remote server."""


@cmd_redis.command()
@_profile_option
def ping(profile: str) -> None:
    """Ping Redis server."""
    _run_svc_cmd(profile, "redis-cli ping", timeout=10)


@cmd_redis.command()
@_profile_option
@click.option("--section", "-s", default="", help="Info section (server, stats, keyspace, etc.)")
def info(profile: str, section: str) -> None:
    """Show Redis server info."""
    _run_svc_cmd(profile, f"redis-cli info {safe_quote(section)}".strip() if section else "redis-cli info", timeout=10)


@cmd_redis.command()
@click.argument("command", nargs=-1, required=True)
@_profile_option
def cli(profile: str, command: tuple[str, ...]) -> None:
    """Run an arbitrary redis-cli command."""
    _run_svc_cmd(profile, f"redis-cli {' '.join(safe_quote(a) for a in command)}", timeout=10)


@cmd_redis.command()
@_profile_option
def stats(profile: str) -> None:
    """Show Redis key metrics (connections, commands, keyspace)."""
    _run_svc_cmd(profile, 'redis-cli info stats | grep -E "^(total_connections|total_commands|keyspace_|instantaneous)"', timeout=10)

# ---------------------------------------------------------------------------
# spyro php — PHP CLI and FPM management
# ---------------------------------------------------------------------------


@click.group()
def cmd_php() -> None:
    """Manage PHP on remote server."""


@cmd_php.command()
@_profile_option
def version(profile: str) -> None:
    """Show PHP version."""
    if _run_svc_cmd(profile, "php -v 2>/dev/null | head -3", timeout=10, show_exit_code=False, exit_on_error=False) != 0:
        _run_svc_cmd(profile, "php --version 2>/dev/null | head -3", timeout=10)


@cmd_php.command()
@_profile_option
def fpm_status(profile: str) -> None:
    """Show PHP-FPM status (pools, processes)."""
    # The binary is often versioned (php-fpm8.3) and -t reports on stderr. pgrep
    # without -f matches process names only, so the shell running this is not listed.
    sudo = "sudo " if load_config().get_profile(profile).sudo else ""  # pool configs and logs are root-readable
    _run_svc_cmd(
        profile,
        'fpm=$(command -v php-fpm || ls /usr/sbin/php-fpm* 2>/dev/null | tail -1); '
        f'[ -n "$fpm" ] && {sudo}"$fpm" -t 2>&1 | tail -1; '
        "pgrep -a php-fpm || echo 'PHP-FPM not running'",
        timeout=10,
    )


@cmd_php.command()
@_profile_option
@click.option("--filter", "-f", default="", help="Filter extensions (grep pattern)")
def extensions(profile: str, filter: str) -> None:
    """List PHP extensions."""
    cmd = "php -m 2>/dev/null | tail -n +2"
    if filter:
        cmd += f" | grep -i {safe_quote(filter)}"
    if _run_svc_cmd(profile, cmd, timeout=10, show_exit_code=False, exit_on_error=False) != 0:
        _run_svc_cmd(profile, "php -m 2>/dev/null || echo 'PHP not available'", timeout=10)


@cmd_php.command()
@_profile_option
@click.option("--option", "-o", default="", help="Specific ini option (e.g. memory_limit)")
def info(profile: str, option: str) -> None:
    """Show PHP configuration."""
    cmd = "php -i 2>/dev/null"
    if option:
        cmd += f" | grep -i {safe_quote(option)}"
    _run_svc_cmd(profile, cmd, timeout=15)


@cmd_php.command()
@_profile_option
@click.option("--timeout", type=float, default=None, help="Timeout in seconds (default: 30)")
def restart(profile: str, timeout: float | None) -> None:
    """Restart PHP-FPM."""
    _run_svc_cmd(profile, "sudo systemctl restart php*-fpm 2>/dev/null || sudo service php*-fpm restart 2>/dev/null || (echo 'Trying sudo kill -USR2...' && sudo kill -USR2 $(pgrep -f 'php-fpm: master' | head -1) 2>/dev/null || echo 'Could not restart PHP-FPM')", timeout=30, cli_timeout=timeout)

# ---------------------------------------------------------------------------
# spyro apache — Apache web server management
# ---------------------------------------------------------------------------


@click.group()
def cmd_apache() -> None:
    """Manage Apache web server on remote server."""


@cmd_apache.command()
@_profile_option
def version(profile: str) -> None:
    """Show Apache version."""
    _run_svc_cmd(profile, "apache2 -v 2>/dev/null || httpd -v 2>/dev/null || echo 'Apache not found'", timeout=10)


@cmd_apache.command()
@_profile_option
def modules(profile: str) -> None:
    """List loaded Apache modules."""
    _run_svc_cmd(profile, "apache2 -M 2>/dev/null || httpd -M 2>/dev/null || echo 'Apache not found'", timeout=10)


@cmd_apache.command()
@_profile_option
def status(profile: str) -> None:
    """Show Apache server status."""
    _run_svc_cmd(profile, "apache2ctl status 2>/dev/null || apachectl status 2>/dev/null || (pgrep -x apache2 >/dev/null && echo 'Apache running' || echo 'Apache not running')", timeout=10)


@cmd_apache.command()
@_profile_option
def sites(profile: str) -> None:
    """List enabled Apache virtual hosts."""
    _run_svc_cmd(profile, "ls -1 /etc/apache2/sites-enabled/ 2>/dev/null || ls -1 /etc/httpd/sites-enabled/ 2>/dev/null || echo 'No sites-enabled found'", timeout=10)


@cmd_apache.command()
@_profile_option
@click.option("--timeout", type=float, default=None, help="Timeout in seconds (default: 30)")
def restart(profile: str, timeout: float | None) -> None:
    """Restart Apache."""
    _run_svc_cmd(profile, "sudo systemctl restart apache2 2>/dev/null || sudo systemctl restart httpd 2>/dev/null || sudo service apache2 restart 2>/dev/null || sudo service httpd restart 2>/dev/null || echo 'Could not restart Apache'", timeout=30, cli_timeout=timeout)
# ---------------------------------------------------------------------------
# spyro nginx — Nginx web server management
# ---------------------------------------------------------------------------

@click.group()
def cmd_nginx() -> None:
    """Manage Nginx web server on remote server."""


@cmd_nginx.command()
@_profile_option
def version(profile: str) -> None:
    """Show Nginx version."""
    _run_svc_cmd(profile, "nginx -v 2>&1 || echo 'Nginx not found'", timeout=10)


@cmd_nginx.command()
@_profile_option
def status(profile: str) -> None:
    """Show Nginx server status."""
    sudo = "sudo " if load_config().get_profile(profile).sudo else ""  # certs are root-readable
    _run_svc_cmd(profile, f"{sudo}nginx -t 2>&1 && (pgrep -x nginx >/dev/null && echo 'Nginx running' || echo 'Nginx not running')", timeout=10)


@cmd_nginx.command()
@_profile_option
def sites(profile: str) -> None:
    """List enabled Nginx site configs."""
    _run_svc_cmd(profile, "ls -1 /etc/nginx/sites-enabled/ 2>/dev/null || ls -1 /etc/nginx/conf.d/ 2>/dev/null || echo 'No site configs found'", timeout=10)


@cmd_nginx.command()
@_profile_option
@click.option("--timeout", type=float, default=None, help="Timeout in seconds (default: 30)")
def restart(profile: str, timeout: float | None) -> None:
    """Restart Nginx."""
    _run_svc_cmd(profile, "sudo systemctl restart nginx 2>/dev/null || sudo service nginx restart 2>/dev/null || sudo nginx -s reload 2>/dev/null || echo 'Could not restart Nginx'", timeout=30, cli_timeout=timeout)

# ---------------------------------------------------------------------------
# spyro caddy — Caddy web server management
# ---------------------------------------------------------------------------


@click.group()
def cmd_caddy() -> None:
    """Manage Caddy web server on remote server."""


@cmd_caddy.command()
@_profile_option
def version(profile: str) -> None:
    """Show Caddy version."""
    _run_svc_cmd(profile, "caddy version 2>&1 || echo 'Caddy not found'", timeout=10)


@cmd_caddy.command()
@_profile_option
def status(profile: str) -> None:
    """Show Caddy server status."""
    _run_svc_cmd(profile, "(pgrep -x caddy >/dev/null || pgrep -f '[c]addy run' >/dev/null) && (caddy version 2>/dev/null || echo 'running') || echo 'Caddy not running'", timeout=10)


@cmd_caddy.command()
@_profile_option
@click.option("--timeout", type=float, default=None, help="Timeout in seconds (default: 30)")
def restart(profile: str, timeout: float | None) -> None:
    """Restart Caddy."""
    _run_svc_cmd(profile, "sudo systemctl restart caddy 2>/dev/null || sudo service caddy restart 2>/dev/null || (sudo kill -USR1 $(pgrep -x caddy | head -1) 2>/dev/null && echo 'Sent reload signal') || echo 'Could not restart Caddy'", timeout=30, cli_timeout=timeout)

# ---------------------------------------------------------------------------
# spyro tinker — Laravel Tinker REPL
# ---------------------------------------------------------------------------


def _is_php_file(path: Path) -> bool:
    """True when *path* opens with a PHP tag (a script), False for bare Tinker lines."""
    with open(path.expanduser(), "rb") as fh:
        return fh.read(64).lstrip().startswith(b"<?")


def _upload_and_run(
    profile: str,
    local_file: Path,
    build_cmd: "Callable[[str], str]",
    *,
    no_escalate: bool,
    label: str,
    timeout: float = 120.0,
    cli_timeout: float | None = None,
) -> int:
    """scp *local_file* to a private remote /tmp name, run ``build_cmd(remote_path)`` there, then delete it.

    The remote name is unguessable (128 random bits): with sudo the file is
    executed as another user, so a predictable name in /tmp would let anyone
    on a shared server pre-create or swap it.
    """
    import uuid

    from ..core.pty_engine import _scp_target
    from ..utils.keychain import prompt_for_credential

    config = load_config()
    p = config.get_profile(profile)
    runner = PTYRunner()
    ssh_pw = prompt_for_credential(profile, p.user)

    tmp_remote = f"/tmp/spyro-{label}-{uuid.uuid4().hex}.php"
    scp_args = build_scp_args(
        src=str(local_file),
        dest=_scp_target(tmp_remote, p.host, p.user),
        host=p.host, user=p.user, port=p.port, key=p.key,
    )
    err_console.print(Text(f"Uploading {local_file.name} to {p.host}:{tmp_remote}...", style="cyan"))
    if runner.run(scp_args, password=ssh_pw, timeout=30) != 0:
        console.print(f"[red]Failed to upload {label}[/red]")
        return 1

    try:
        if p.sudo and p.sudo_user and not no_escalate:
            # scp keeps the local mode (eval's temp file is 0600) and sudo_user
            # is a different account than the one that owns the upload.
            runner.run(
                build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
                + [f"chmod 644 {safe_quote(tmp_remote)}"],
                password=ssh_pw, timeout=10,
            )
        command = f"{_capistrano_cd(p.remote_path)} && {_sudo_prefix(p, no_escalate)}{build_cmd(safe_quote(tmp_remote))}"
        return _run_svc_cmd(
            profile, command, timeout=timeout, cli_timeout=cli_timeout,
            escalate=p.sudo and not no_escalate, prefix="", exit_on_error=False,
        )
    finally:
        clean = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
        clean.append(f"rm -f {safe_quote(tmp_remote)}")
        runner.run(clean, password=ssh_pw, timeout=10)


@click.command()
@click.option("--eval", "-e", default="", help="Evaluate expression and exit")
@click.option("--file", "-f", type=click.Path(exists=True), help="Run PHP file")
@click.option("--no-escalate", is_flag=True, help="Run as the SSH user (no sudo or su)")
@click.option("--timeout", type=float, default=None, help="Command timeout in seconds (default: 120)")
@_profile_option
def cmd_tinker(eval: str, file: str | None, no_escalate: bool, timeout: float | None, profile: str) -> None:
    """Run Laravel Tinker interactively or with --eval/--file.

    Examples:
      spyro tinker -p staging                          # Interactive REPL
      spyro tinker -p staging -e "User::count()"       # One-shot eval
      spyro tinker -p staging -f script.php            # Run file
    """
    config = load_config()
    p = config.get_profile(profile)

    if not p.artisan:
        raise click.ClickException(f"Profile '{profile}' is not configured for artisan")

    escalate = p.sudo and not no_escalate

    if file:
        _exit_with(_upload_and_run(
            profile, Path(file).expanduser().resolve(),
            # *remote* is spyro's own /tmp/spyro-tinker-<hex>.php: nothing in it needs escaping
            (lambda remote: "php artisan tinker --execute=" + safe_quote(f'require "{remote}";'))
            if _is_php_file(Path(file)) else (lambda remote: f"php artisan tinker < {remote}"),
            no_escalate=no_escalate, label="tinker", cli_timeout=timeout,
        ))
        return

    cd_cmd = _capistrano_cd(p.remote_path)
    if eval:
        tinker_cmd = f"{cd_cmd} && {_sudo_prefix(p, no_escalate)}php artisan tinker --execute={safe_quote(eval)}"
        _run_svc_cmd(profile, tinker_cmd, timeout=120.0, cli_timeout=timeout, escalate=escalate, prefix="")
        return

    # Interactive REPL: needs a remote tty whether or not sudo is involved
    from ..utils.keychain import prompt_for_credential

    ssh_args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    ssh_args.insert(1, "-t")
    repl = f"{cd_cmd} && {_sudo_prefix(p, no_escalate)}php artisan tinker"
    ssh_pw = prompt_for_credential(profile, p.user)
    creds: dict[str, object] = {"sudo_password": ""}
    if escalate:
        repl, creds = _escalated(p, profile, repl)
    ssh_args.append(repl)

    console.print(f"[cyan]Starting Tinker on {profile}...[/cyan]")
    console.print("[dim]Exit with Ctrl+D or type 'exit'[/dim]")
    PTYRunner().interactive_run(ssh_args, password=ssh_pw, **creds, timeout=30.0)


# ---------------------------------------------------------------------------
# spyro eval — Evaluate PHP expression on remote Laravel
# ---------------------------------------------------------------------------


def _laravel_alias_php() -> str:
    """Generate PHP code that registers PsySH-style short aliases.

    Reads ``config('app.aliases')`` and calls ``class_alias()`` for each,
    so facades like ``DB``, ``Schema``, ``Cache``, ``Route`` etc. resolve
    without the full namespace. Also scans ``app/Models/`` for Eloquent
    models and aliases them (e.g. ``User`` -> ``App\\Models\\User``).

    Returns an empty string if the Laravel app doesn't have aliases
    configured (safe to concatenate unconditionally).
    """
    p = '\\Illuminate\\Support\\Facades\\App'
    return (
        "// Register PsySH-style short aliases from config(app.aliases)\n"
        f"$aliases = {p}::make('config')->get('app.aliases', []);\n"
        "if (is_array($aliases)) {\n"
        "    foreach ($aliases as $alias => $fqcn) {\n"
        "        if (is_string($alias) && is_string($fqcn)\n"
        "            && !class_exists($alias, false)) {\n"
        "            class_alias($fqcn, $alias);\n"
        "        }\n"
        "    }\n"
        "}\n"
        "\n"
        "// Auto-import models from app/Models/\n"
        f"$modelsDir = {p}::make('path') . '/Models';\n"
        "if (is_dir($modelsDir)) {\n"
        "    foreach (glob($modelsDir . '/*.php') as $modelFile) {\n"
        "        $className = basename($modelFile, '.php');\n"
        "        $fqcn = 'App\\\\Models\\\\' . $className;\n"
        "        if (!class_exists($className, false)) {\n"
        "            class_alias($fqcn, $className);\n"
        "        }\n"
        "    }\n"
        "}\n"
    )


def build_eval_php(expression: str, json_output: bool = False, no_aliases: bool = False) -> str:
    """Build a PHP script that boots Laravel and evaluates *expression*.

    The script boots Laravel via bootstrap/app.php, evaluates the expression
    inside a closure, and echoes the result via ``print_r`` or ``json_encode``.

    Args:
        expression: PHP expression to evaluate (e.g. ``User::count()``).
        json_output: If True, wrap result in ``json_encode()`` instead of
            ``print_r``.
        no_aliases: If True, skip registering PsySH-style short aliases
            (``DB``, ``Schema``, model classes, etc.).

    Returns:
        Complete PHP source code as a string.
    """
    if json_output:
        output_expr = (
            f"json_encode((function() {{ return {expression}; }})(),"
            " JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)"
        )
    else:
        output_expr = f"print_r((function() {{ return {expression}; }})(), true)"

    alias_code = "" if no_aliases else _laravel_alias_php()

    return (
        "<?php\n"
        "\n"
        "$base = getcwd();\n"
        "require $base . '/vendor/autoload.php';\n"
        "$app = require_once $base . '/bootstrap/app.php';\n"
        "$kernel = $app->make(Illuminate\\Contracts\\Console\\Kernel::class);\n"
        "$kernel->bootstrap();\n"
        "\n"
        + alias_code + "\n"
        "echo " + output_expr + ";\n"
        "echo \"\\n\";\n"
    )


@click.command()
@click.argument("expression")
@click.option("--json", "json_output", is_flag=True, help="Output as JSON")
@click.option("--no-aliases", is_flag=True, help="Skip PsySH-style short aliases (require full namespaces)")
@click.option("--no-escalate", is_flag=True, help="Run as the SSH user (no sudo or su)")
@click.option("--timeout", type=float, default=None, help="Command timeout in seconds (default: 120)")
@_profile_option
def cmd_eval(expression: str, json_output: bool, no_aliases: bool, no_escalate: bool, timeout: float | None, profile: str) -> None:
    """Evaluate a PHP expression on the remote Laravel server (PHP only).

    For shell commands, Python, Node or Docker use ``spyro run``.

    Boots Laravel via bootstrap/app.php and evaluates the expression directly
    with php CLI (no PsySH). By default, registers PsySH-style short aliases
    (``DB``, ``Schema``, ``Cache``, model classes, etc.) so you can use short
    class names. Use ``--no-aliases`` to require full namespaces.

    Outputs the result reliably. Avoids the quoting and output-capture
    issues of `spyro tinker -e`.

    Examples:

      spyro eval 'User::count()' -p staging

      spyro eval 'DB::table("users")->count()' -p staging --json

      spyro eval 'BillExchange::where("enabled", true)->count()' -p staging
    """
    config = load_config()
    p = config.get_profile(profile)

    if not p.artisan:
        raise click.ClickException(f"Profile '{profile}' is not configured for artisan")

    if not p.remote_path:
        raise click.ClickException(f"Profile '{profile}' has no remote_path configured")

    import tempfile

    # mkstemp creates the file 0600: the expression may contain sensitive data
    fd, tmp_name = tempfile.mkstemp(prefix="spyro-eval-", suffix=".php")
    tmp_local = Path(tmp_name)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(build_eval_php(expression, json_output, no_aliases))
        _exit_with(_upload_and_run(
            profile, tmp_local, lambda remote: f"php {remote}",
            no_escalate=no_escalate, label="eval", cli_timeout=timeout,
        ))
    finally:
        tmp_local.unlink(missing_ok=True)


@click.command()
@click.argument("file", type=click.Path(exists=True, dir_okay=False, readable=True))
@_profile_option
@click.option("--no-escalate", is_flag=True, help="Run as the SSH user (no sudo or su)")
@click.option("--timeout", type=float, default=None, help="Command timeout in seconds (default: 120)")
def cmd_script(file: str, profile: str, no_escalate: bool, timeout: float | None) -> None:
    """Upload a PHP file and run it with plain ``php`` on the remote server.

    Reads a local .php file, uploads it to the remote server, executes it
    with ``php`` from the configured ``remote_path``, prints the output,
    and cleans up the remote temp file. The local file is untouched.
    The remote exit status becomes spyro's exit status.

    Laravel is NOT booted: the script must load it itself (``require
    'vendor/autoload.php'`` then ``bootstrap/app.php``). To evaluate an
    expression inside the app use ``spyro eval``.

    Examples:

      spyro script fix_stuck_users.php -p staging

      spyro script app/scripts/deploy_hook.php -p staging
    """
    config = load_config()
    p = config.get_profile(profile)

    if not p.remote_path:
        raise click.ClickException(f"Profile '{profile}' has no remote_path configured")

    file_path = Path(file).expanduser().resolve()
    if not file_path.exists():
        raise click.ClickException(f"File not found: {file_path}")

    _exit_with(_upload_and_run(
        profile, file_path, lambda remote: f"php {remote}",
        no_escalate=no_escalate, label="script", cli_timeout=timeout,
    ))


# ---------------------------------------------------------------------------
# spyro db — Database commands (MySQL/MariaDB/PostgreSQL)
# ---------------------------------------------------------------------------


def _detect_db_client(profile: str) -> str:
    """Detect which database client is available locally (mysql, mariadb, psql)."""
    for client in ["mariadb", "mysql", "psql"]:
        if shutil.which(client):
            return client
    return "mysql"


def _run_db_query(profile: str, query: str, tunnel_port: int | None = None) -> tuple[int, str]:
    """Run a SQL query through the tunnel and return (exit_code, output)."""
    _, db, local_port = _db_target(profile, port=tunnel_port)
    client = _detect_db_client(profile)
    try:
        result = subprocess.run(
            client_argv(client, db, local_port, query),
            capture_output=True, text=True, timeout=30, env=client_env(db, local_port),
        )
    except FileNotFoundError:
        return 1, "Client not found. Install mysql-client, mariadb-client, or postgresql-client."
    except subprocess.TimeoutExpired:
        return 1, "Query timed out"
    if result.returncode == 0:
        return 0, result.stdout
    return result.returncode, (result.stderr or result.stdout).strip()


@click.group(invoke_without_command=True)
@click.pass_context
def cmd_db(ctx: click.Context) -> None:
    """Database commands (MySQL/MariaDB/PostgreSQL)."""
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


@cmd_db.command()
@click.option("--port", type=int, help="Override local port")
@_profile_option
def tunnel(port: int | None, profile: str) -> None:
    """Start tunnel and print connection URL."""
    p, db, local_port = _db_target(profile, port=port)
    console.print("\n[bold green]Database tunnel active[/bold green]")
    console.print(f"  Profile:   {profile}")
    console.print(f"  Local:     127.0.0.1:{local_port}")
    console.print(f"  Remote:    {p.host}:{db.port}")
    console.print(Text(f"  URL:       {generate_connection_url(db, port_override=local_port)}"))


@cmd_db.command()
@click.option("--no-tunnel", is_flag=True, help="Skip tunnel management")
@_profile_option
def shell(no_tunnel: bool, profile: str) -> None:
    """Launch pre-authenticated database CLI (mysql/mariadb/psql)."""
    _, db, local_port = _db_target(profile, no_tunnel=no_tunnel)
    client = _detect_db_client(profile)
    if not shutil.which(client):
        raise click.ClickException("No database client found. Install mysql, mariadb, or psql.")
    console.print(f"[cyan]Connecting to {db.name} via {client}...[/cyan]")
    os.execvpe(client, client_argv(client, db, local_port), client_env(db, local_port))


@cmd_db.command()
@click.option("--port", type=int, help="Override local port")
@_profile_option
def ping(port: int | None, profile: str) -> None:
    """Test database connectivity through the tunnel."""
    p, db, local_port = _db_target(profile, port=port)
    client = _detect_db_client(profile)
    console.print(f"[cyan]Pinging {db.driver}@{p.host}:{db.port} via 127.0.0.1:{local_port}...[/cyan]")
    env = client_env(db, local_port)
    if client in ("mysql", "mariadb"):
        cmd = ["mysqladmin", "-h127.0.0.1", f"-P{local_port}", f"-u{db.user}", "--skip-ssl", "ping", "--silent"]
        ok_text, missing = "✓ mysqld is alive", "mysqladmin not found locally"
    else:
        cmd = ["psql", "-c", "SELECT 1"]
        ok_text, missing = "✓ PONG", "psql not found locally"
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=10, env=env)
    except FileNotFoundError:
        raise click.ClickException(missing) from None
    except subprocess.TimeoutExpired:
        raise click.ClickException("Ping timed out") from None
    stdout, stderr = result.stdout.decode(errors="replace"), result.stderr.decode(errors="replace")
    if result.returncode == 0 or "mysqld is alive" in stdout:
        console.print(f"[green]{ok_text}[/green]")
    elif "Access denied" in stderr:
        raise click.ClickException("Access denied")
    else:
        raise click.ClickException(f"Ping failed: {stderr.strip()[:200]}")


@cmd_db.command()
@click.argument("query")
@click.option("--port", type=int, help="Override local port")
@_profile_option
def query(profile: str, query: str, port: int | None) -> None:
    """Run a SQL query through the tunnel."""
    ec, output = _run_db_query(profile, query, tunnel_port=port)
    if ec != 0:
        raise click.ClickException(output)
    for line in output.splitlines():
        _remote(line)


@cmd_db.command()
@click.option("--port", type=int, help="Override local port")
@_profile_option
def list_databases(port: int | None, profile: str) -> None:
    """List databases on the remote server."""
    sql = "\\l" if _detect_db_client(profile) == "psql" else "SHOW DATABASES"
    ec, output = _run_db_query(profile, sql, tunnel_port=port)
    if ec != 0:
        raise click.ClickException(output)
    for line in output.splitlines():
        _remote(line)


# ---------------------------------------------------------------------------
# spyro logs — Remote log viewing (Laravel, Nginx, Apache, PHP)
# ---------------------------------------------------------------------------


@click.group(invoke_without_command=True)
@click.pass_context
def cmd_logs(ctx: click.Context) -> None:
    """View remote logs (Laravel, Nginx, Apache, PHP-FPM).

    Subcommands:
      laravel      Tail the Laravel log file
      nginx        Tail Nginx access log
      nginx-error  Tail Nginx error log
      apache       Tail Apache access log
      php          Tail PHP-FPM log
      tunnel       Tail spyro's own tunnel log for a profile (default)
    """
    if ctx.invoked_subcommand is None:
        from ..utils.paths import spyro_home
        log_dir = spyro_home() / "logs"
        if not log_dir.exists() or not any(log_dir.iterdir()):
            console.print("[yellow]No supervisor log files found[/yellow]")
            console.print("Try: spyro logs laravel -p staging  or  spyro logs tunnel staging")
            return
        console.print("[cyan]Available supervisor logs:[/cyan]")
        for log_file in sorted(log_dir.glob("*.log")):
            console.print(f"  {log_file.stem}.log")
        console.print("\n[yellow]Use: spyro logs tunnel <profile> [-f][/yellow]")


_LOG_LEVELS = ("debug", "info", "notice", "warning", "error", "critical", "alert", "emergency")
_LOG_ENTRY = "^[[][0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]"  # no backslashes: awk -v would eat them


def _laravel_log_command(
    log_dir: str, lines: int, follow: bool, grep: str | None, level: str | None
) -> str:
    """Shell snippet that picks the newest laravel*.log and shows it, optionally filtered.

    Daily/stack channels write laravel-YYYY-MM-DD.log; laravel.log may sit empty
    beside them. ``--level`` keeps whole entries (stack-trace lines follow their
    header). Filters run over the entire file and ``lines`` caps the matches; when
    following, they run on the stream after the last ``lines`` lines.
    """
    select = f'f=$(ls -t {log_dir}/laravel*.log 2>/dev/null | head -1); '
    filters: list[str] = []
    if level:
        wanted = "|".join(x.upper() for x in _LOG_LEVELS[_LOG_LEVELS.index(level):])
        awk = (
            f"awk -v re={safe_quote(f'[.]({wanted})[:]')} "
            f"-v start={safe_quote(_LOG_ENTRY)} "
            "'$0 ~ start { keep = ($0 ~ re) } keep { print; fflush() }'"
        )
        filters.append(awk)
    if grep:
        # awk reads the pattern from the environment: -v would eat backslashes, and
        # grep --line-buffered is GNU-only. fflush() keeps -f streaming.
        filters.append(f"PAT={safe_quote(grep)} awk '$0 ~ ENVIRON[\"PAT\"] {{ print; fflush() }}'")
    n = int(lines)
    if follow:
        stream = f'tail -n {n} -f "$f"'
        body = " | ".join([stream, *filters])
    elif filters:
        body = " | ".join(['cat "$f"', *filters, f"tail -n {n}"])
    else:
        body = f'tail -n {n} "$f"'
    return select + f'if [ -n "$f" ]; then {body}; else echo \'Log not found\'; fi'


@cmd_logs.command()
@_profile_option
@click.option("--lines", "-n", default=50, help="Number of lines (matches when filtering)")
@click.option("--follow", "-f", is_flag=True, help="Follow log output")
@click.option("--grep", "-g", "grep_pattern", default=None, help="Only lines matching this extended regex (awk ERE)")
@click.option(
    "--level", "-l", type=click.Choice(_LOG_LEVELS, case_sensitive=False), default=None,
    help="Only entries at this level or worse (with their stack traces)",
)
def laravel(profile: str, lines: int, follow: bool, grep_pattern: str | None, level: str | None) -> None:
    """Tail the newest Laravel log, optionally filtered by level and regex.

    Examples:

      spyro logs laravel -p staging --level error

      spyro logs laravel -p staging -g 'user=42' -n 100
    """
    config = load_config()
    p = config.get_profile(profile)
    log_dir = safe_quote(f"{p.remote_path}/storage/logs")
    cmd = _laravel_log_command(log_dir, lines, follow, grep_pattern, level.lower() if level else None)
    _run_svc_cmd(profile, cmd, timeout=None if follow else 15)


@cmd_logs.command()
@_profile_option
@click.option("--lines", "-n", default=50, help="Number of lines")
@click.option("--follow", "-f", is_flag=True, help="Follow log output")
def nginx(profile: str, lines: int, follow: bool) -> None:
    """Tail Nginx access log."""
    tail_flag = " -f" if follow else ""
    tail = ("sudo " if load_config().get_profile(profile).sudo else "") + "tail"  # logs are usually root/adm-only
    _run_svc_cmd(profile, f"{tail} -n {int(lines)}{tail_flag} /var/log/nginx/access.log 2>/dev/null || {tail} -n {int(lines)}{tail_flag} /var/log/nginx/*access* 2>/dev/null || echo 'Nginx access log not found'", timeout=None if follow else 15)


@cmd_logs.command(name="nginx-error")
@_profile_option
@click.option("--lines", "-n", default=50, help="Number of lines")
@click.option("--follow", "-f", is_flag=True, help="Follow log output")
def nginx_error(profile: str, lines: int, follow: bool) -> None:
    """Tail Nginx error log."""
    tail_flag = " -f" if follow else ""
    tail = ("sudo " if load_config().get_profile(profile).sudo else "") + "tail"  # logs are usually root/adm-only
    _run_svc_cmd(profile, f"{tail} -n {int(lines)}{tail_flag} /var/log/nginx/error.log 2>/dev/null || echo 'Nginx error log not found'", timeout=None if follow else 15)


@cmd_logs.command()
@_profile_option
@click.option("--lines", "-n", default=50, help="Number of lines")
@click.option("--follow", "-f", is_flag=True, help="Follow log output")
def apache(profile: str, lines: int, follow: bool) -> None:
    """Tail Apache access log."""
    tail_flag = " -f" if follow else ""
    tail = ("sudo " if load_config().get_profile(profile).sudo else "") + "tail"  # logs are usually root/adm-only
    _run_svc_cmd(profile, f"{tail} -n {int(lines)}{tail_flag} /var/log/apache2/access.log 2>/dev/null || {tail} -n {int(lines)}{tail_flag} /var/log/httpd/access_log 2>/dev/null || echo 'Apache access log not found'", timeout=None if follow else 15)


@cmd_logs.command()
@_profile_option
@click.option("--lines", "-n", default=50, help="Number of lines")
@click.option("--follow", "-f", is_flag=True, help="Follow log output")
def php(profile: str, lines: int, follow: bool) -> None:
    """Tail PHP-FPM error log."""
    tail_flag = " -f" if follow else ""
    tail = ("sudo " if load_config().get_profile(profile).sudo else "") + "tail"  # logs are usually root/adm-only
    _run_svc_cmd(profile, f"{tail} -n {int(lines)}{tail_flag} /var/log/php*-fpm.log 2>/dev/null || {tail} -n {int(lines)}{tail_flag} /var/log/php*.log 2>/dev/null || echo 'PHP-FPM log not found'", timeout=None if follow else 15)


@cmd_logs.command("tunnel")
@click.argument("profile_name", required=True)
@click.option("--follow", "-f", is_flag=True, help="Follow log output")
def logs_tunnel(profile_name: str, follow: bool) -> None:
    """Tail spyro's own tunnel log for a profile (a local file; nothing to do with remote Supervisor)."""
    from ..utils.paths import spyro_home
    log_file = spyro_home() / "logs" / f"{profile_name}.log"
    if not log_file.exists():
        console.print(f"[red]No tunnel log for '{profile_name}'[/red]")
        raise SystemExit(1)
    _show_log(log_file, follow)


def _hidden_alias(group: click.Group, command: click.Command, name: str) -> None:
    """Keep an old or duplicate command name working without listing it in --help."""
    import copy

    alias = copy.copy(command)
    alias.hidden = True
    group.add_command(alias, name)


_hidden_alias(cmd_logs, logs_tunnel, "supervisor")  # its name before it clashed with `spyro supervisor`


@cmd_db.command()
@click.option("--tables", "-t", default="", help="Comma-separated tables (e.g. users,posts)")
@click.option("--output", "-o", default="", help="Output path (default: ./<profile>-<db>-<timestamp>.sql)")
@click.option("--gzip", "-z", is_flag=True, help="Compress with gzip")
@click.option("--no-data", "-d", is_flag=True, help="Schema only, no data")
@click.option("--where", "-w", default="", help="WHERE clause for row filter")
@_profile_option
def dump(profile: str, tables: str, output: str, gzip: bool, no_data: bool, where: str) -> None:
    """Dump remote database to local file.

    \b
    Examples:
      spyro db dump -p staging                          # Full dump
      spyro db dump -p staging -t users,posts           # Specific tables
      spyro db dump -p staging -t users -w "id > 100"   # Filtered rows
      spyro db dump -p staging -z                       # Gzipped
      spyro db dump -p staging -d                       # Schema only
      spyro db dump -p staging -o ./backups/latest.sql  # Custom path
    """
    import gzip as gz
    from datetime import datetime

    config = load_config()
    p = config.get_profile(profile)
    db = _resolve_db(p, profile)
    table_list = [t.strip() for t in tables.split(",") if t.strip()]

    if db.driver not in ("mysql", "mariadb"):
        raise click.ClickException(f"Dump not yet supported for driver: {db.driver}")

    # mysqldump runs on the remote server. Every argument is shell-quoted, and
    # the password is fed through stdin into MYSQL_PWD rather than put on a
    # command line that `ps` (on either machine) can read.
    parts = [
        "mysqldump", f"-h{db.host}", f"-P{db.port}", f"-u{db.user}",
        "--single-transaction", "--quick", "--no-tablespaces", "--routines", "--triggers",
    ]
    if no_data:
        parts.append("--no-data")
    if where:
        parts += ["--where", where]
    parts.append(db.name)
    parts += table_list
    remote_cmd = " ".join(safe_quote(a) for a in parts)
    if db.password:
        remote_cmd = "IFS= read -r MYSQL_PWD && export MYSQL_PWD && " + remote_cmd
    # Whatever the account's login shell is (csh and fish reject `IFS=` and
    # `&&` chains), run it under POSIX sh.
    remote_cmd = f"sh -c {safe_quote(remote_cmd)}"

    if output:
        output_path = Path(output).expanduser().resolve()
        if gzip and not output_path.name.endswith(".gz"):
            output_path = output_path.with_name(output_path.name + ".gz")
    else:
        tbl_suffix = f"-{'-'.join(table_list)}" if table_list else ""
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = Path.cwd() / f"{profile}-{db.name}{tbl_suffix}-{ts}{'.sql.gz' if gzip else '.sql'}"
    output_path.parent.mkdir(parents=True, exist_ok=True)

    console.print(Text(f"Dumping '{db.name}' from {p.host}...", style="cyan"))
    if table_list:
        console.print(Text(f"  Tables: {', '.join(table_list)}"))
    if where:
        console.print(Text(f"  WHERE: {where}"))
    console.print(Text(f"  Output: {output_path}"))

    # 1. Authenticate through the PTY engine (keychain password). That opens an
    #    ssh ControlMaster, which the next step reuses without any password.
    from ..utils.keychain import prompt_for_credential

    base = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    ec = PTYRunner().run(
        base + ["true"], password=prompt_for_credential(profile, p.user),
        on_output=lambda line: _remote(line, "  "), timeout=30.0,
    )
    if ec != 0:
        raise click.ClickException(f"Could not connect to {p.host} (exit code: {ec})")

    # 2. Stream the dump as raw bytes. A PTY would rewrite newlines, strip
    #    control bytes, merge stderr into the data and buffer it all in memory.
    #    BatchMode is listed first because ssh keeps the first value it sees.
    import tempfile

    ssh_args = list(base)
    ssh_args[1:1] = ["-o", "BatchMode=yes", "-o", "Compression=yes"]
    ssh_args.append(remote_cmd)

    part = output_path.with_name(output_path.name + ".part")
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # dumps hold real data
    raw = os.fdopen(fd, "wb")
    sink = gz.GzipFile(fileobj=raw, mode="wb") if gzip else raw
    proc = None
    try:
        with tempfile.TemporaryFile() as err:
            proc = subprocess.Popen(ssh_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
            if db.password:
                proc.stdin.write(db.password.encode() + b"\n")
            proc.stdin.close()
            shutil.copyfileobj(proc.stdout, sink, 1 << 20)
            rc = proc.wait()
            err.seek(0)
            err_text = err.read().decode(errors="replace").strip()
        sink.close()
        raw.close()
        if rc != 0 or part.stat().st_size == 0:
            raise click.ClickException(
                f"Dump failed (exit code: {rc})" + (f": {err_text.splitlines()[-1]}" if err_text else "")
            )
        os.replace(part, output_path)
    except BaseException:
        if proc and proc.poll() is None:
            proc.kill()
        for f in (sink, raw):
            try:
                f.close()
            except Exception:
                pass
        part.unlink(missing_ok=True)
        raise

    size = output_path.stat().st_size
    size_str = f"{size/1024:.1f} KB" if size < 1024**2 else f"{size/1024**2:.1f} MB"
    console.print("[green]✓ Dump complete[/green]")
    console.print(Text(f"  File:  {output_path}"))
    console.print(f"  Size:  {size_str}")


# ---------------------------------------------------------------------------
# Version check (shared between notify and update)
# ---------------------------------------------------------------------------


_CHECK_CACHE = None  # (needs_update, latest_tag) cached per process


def _fetch_latest_version(timeout: float = 15) -> str | None:
    """Fetch the latest published GitHub *release* (not a bare tag).

    Returns the version string (e.g. "0.8.7") or None on failure. Drafts and
    prereleases are never "latest", so unpublished work cannot reach users.
    """
    import json
    import urllib.request

    try:
        req = urllib.request.Request(
            "https://api.github.com/repos/peterson-umoke/spyro-cli/releases/latest",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "spyro-cli"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode()).get("tag_name", "").lstrip("v") or None
    except Exception:
        return None


def _fetch_release_notes(tag: str, timeout: float = 5) -> str:
    """Return the GitHub release body for v*tag*, or "" when unavailable."""
    import json
    import urllib.request

    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/peterson-umoke/spyro-cli/releases/tags/v{tag}",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "spyro-cli"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return (json.loads(resp.read().decode()).get("body") or "").strip()
    except Exception:
        return ""


def _compare_versions(current: str, latest: str) -> bool:
    """Return True if *latest* > *current* (strict semver comparison)."""
    try:
        current_parts = tuple(int(x) for x in current.split("."))
        latest_parts = tuple(int(x) for x in latest.split("."))
        return current_parts < latest_parts
    except (ValueError, AttributeError):
        return False


def notify_update() -> None:
    """Print a one-line notice on *stderr* if a newer release exists.

    Runs after the command, only when stderr is a terminal (so scripts and
    ``--json`` pipelines never see it or wait for it). The answer is cached for
    24h; a failed check is cached for 1h so being offline costs one short
    timeout, not one per command.
    """
    import json
    import time

    from .. import __version__ as current_version
    global _CHECK_CACHE

    if not sys.stderr.isatty():
        return

    def show(needs_update: bool, latest: str) -> None:
        if needs_update:
            err_console.print(f"[yellow]Update available: v{current_version} → v{latest}[/yellow]")
            err_console.print("  Run [bold]spyro update[/bold] to upgrade.")

    # Per-process cache
    if _CHECK_CACHE is not None:
        show(*_CHECK_CACHE)
        return

    # Disk cache
    from ..utils.paths import spyro_home
    cache_path = spyro_home() / "version_check"
    now = time.time()

    try:
        if cache_path.exists():
            data = json.loads(cache_path.read_text())
            if now - data.get("checked_at", 0) < data.get("ttl", 86400):
                _CHECK_CACHE = (data.get("needs_update", False), data.get("latest_version", ""))
                show(*_CHECK_CACHE)
                return
    except Exception:
        pass

    latest_tag = _fetch_latest_version(timeout=3)
    needs_update = latest_tag is not None and _compare_versions(current_version, latest_tag)
    _CHECK_CACHE = (needs_update, latest_tag or "")

    try:
        cache_path.write_text(json.dumps({
            "checked_at": now,
            "ttl": 86400 if latest_tag else 3600,
            "needs_update": needs_update,
            "latest_version": latest_tag or "",
        }))
    except Exception:
        pass

    show(*_CHECK_CACHE)


# ---------------------------------------------------------------------------
# spyro update
# ---------------------------------------------------------------------------


@click.command()
@click.option("--force", "-f", is_flag=True, help="Force reinstall even if already up to date")
@click.option("--check", is_flag=True, help="Only check for updates, don't install")
def cmd_update(force: bool, check: bool) -> None:
    """Self-update spyro to the latest version from GitHub.

    Checks the repository for the latest tag via the GitHub API, compares it
    against the currently installed version, and reinstalls via ``uv tool
    install --reinstall`` from the canonical git URL.

    Works whether spyro was installed with ``uv tool install`` or via pip.
    The release lookup uses the GitHub REST API, but installing clones the
    repository, so ``git`` must be on PATH.
    """
    from .. import __version__ as current_version

    console.print("[bold cyan]Spyro Update[/bold cyan]\n")
    console.print(f"  Installed: v{current_version}\n")

    GIT_BASE = "git+https://github.com/peterson-umoke/spyro-cli"

    # ── Fetch latest tag from GitHub API ──────────────────────────────────
    console.print("[cyan]Checking for updates...[/cyan]")
    latest_tag = _fetch_latest_version()
    if latest_tag is None:
        console.print("[red]Could not determine latest version from GitHub[/red]")
        raise SystemExit(1)

    console.print(f"  Remote latest: v{latest_tag}")

    # ── Compare versions ──────────────────────────────────────────────────
    needs_update = _compare_versions(current_version, latest_tag)

    if not needs_update:
        console.print(f"\n[green]✓ spyro is already up to date (v{current_version})[/green]")
        if not force:
            return
        console.print("[yellow]   --force: reinstalling anyway...[/yellow]\n")

    if needs_update:
        notes = _fetch_release_notes(latest_tag)
        if notes:
            console.print("\n[bold]What's new[/bold]")
            console.print(Text(notes))  # Text: release notes may contain [brackets]

    if check:
        if needs_update:
            console.print(f"\n[yellow]Update available: v{current_version} → v{latest_tag}[/yellow]")
            console.print("Run [bold]spyro update[/bold] to upgrade.")
        return

    # ── Reinstall via uv tool ─────────────────────────────────────────────
    console.print("\n[cyan]Installing latest version...[/cyan]")

    install_url = f"{GIT_BASE}@v{latest_tag}"

    uv = shutil.which("uv")
    if uv:
        pip_or_uv = [uv, "tool", "install", "--reinstall", install_url]
        label = "uv"
    else:
        pip = shutil.which("pip") or shutil.which("pip3") or "pip3"
        pip_or_uv = [pip, "install", "--upgrade", install_url]
        label = "pip"

    # Resolve every lazy import before the install: it replaces rich/spyro files
    # under this running process, so a later lazy import loads mismatched files.
    from ..utils.paths import spyro_home

    try:
        install = subprocess.run(
            pip_or_uv,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if install.returncode != 0:
            click.echo("Installation failed:", err=True)
            click.echo(f"  {install.stderr.strip()}", err=True)
            return
        # Invalidate cache after successful update
        cache_path = spyro_home() / "version_check"
        try:
            cache_path.unlink()
        except Exception:
            pass
        global _CHECK_CACHE
        _CHECK_CACHE = None
        # Plain echo, not rich: the install just swapped rich's files under us
        # (rich lazy-loads unicode tables -> ModuleNotFoundError).
        click.echo(f"✓ spyro updated to v{latest_tag}")
        click.echo(f"  (via {label} — you may need to restart your shell)")
    except subprocess.TimeoutExpired:
        click.echo("Installation timed out", err=True)
        return


# ---------------------------------------------------------------------------
# spyro ssh
# ---------------------------------------------------------------------------


def _interactive_ssh(profile: str, from_home: bool = False) -> None:
    """Open an interactive SSH session for the given profile.

    Starts in the profile's ``remote_path`` when it sets one; *from_home* starts
    in the login user's home directory instead (what a plain ``ssh`` gives).
    """
    config = load_config()
    p = config.get_profile(profile)
    start = None if from_home or not p.remote_path_set else p.remote_path

    ssh_args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    # Force PTY allocation for interactive session
    ssh_args.insert(1, "-t")
    if start:
        ssh_args.append(_shell_in_dir(start))
    # No command otherwise: SSH opens the login shell in the home directory.

    from ..utils.keychain import prompt_for_credential

    ssh_pw = prompt_for_credential(profile, p.user)

    where = f" in {start}" if start else ""
    console.print(Text(f"Connecting to {p.host} ({profile}){where}...", style="cyan"))

    # No sudo password: a plain shell shows no sudo prompt during login, and
    # anything you run later is typed by you, after the credentials are zeroed.
    exit_code = PTYRunner().interactive_run(ssh_args, password=ssh_pw, timeout=30.0)

    if exit_code == 124:
        console.print("\n[red]Timed out while logging in (30s)[/red]")
    elif exit_code != 0:
        console.print(f"\n[red]Session exited with code: {exit_code}[/red]")


@click.command()
@click.option("--profile", "-p", default=None, help="Profile name (auto-detects if only one exists)")
@click.option(
    "--home", "--root", "from_home", is_flag=True,
    help="Start in your home directory (where ssh normally lands) instead of the profile's remote_path",
)
def cmd_ssh(profile: str | None, from_home: bool) -> None:
    """Open an interactive shell on a profile's server.

    Starts in the profile's remote_path (when spyro.toml sets one); use --home
    to start in your home directory instead. Uses keychain-stored credentials
    and handles auth automatically.
    """
    profile = resolve_profile(profile)
    _interactive_ssh(profile, from_home=from_home)


# ---------------------------------------------------------------------------
# spyro profiles — what each profile resolves to (local only, no network)
# ---------------------------------------------------------------------------


def _profile_summary(p: ProfileConfig) -> dict[str, object]:
    """Resolved, secret-free view of a profile (the db password is never included)."""
    return {
        "name": p.name,
        "host": p.host,
        "user": p.user,
        "port": p.port,
        "key": p.key,
        "remote_path": p.remote_path,
        "remote_path_set": p.remote_path_set,
        "artisan": p.artisan,
        "wordpress": p.wordpress,
        "sudo": p.sudo,
        "sudo_user": p.sudo_user,
        "su": p.su,
        "forwarded_ports": p.forwarded_ports,
        "db": {"driver": p.db.driver, "name": p.db.name, "host": p.db.host, "port": p.db.port},
    }


@click.command(name="profiles")
@click.option("--profile", "-p", default=None, help="Show only this profile")
@click.option("--json", "json_output", is_flag=True, help="Output as JSON")
def cmd_profiles(profile: str | None, json_output: bool) -> None:
    """Show every profile as spyro resolves it (spyro.toml plus ~/.ssh/config).

    Local only: nothing connects to a server. Passwords are never shown.
    """
    config = load_config()
    names = [profile] if profile else config.profile_names
    rows = [_profile_summary(config.get_profile(n)) for n in names]
    if json_output:
        _emit_json(rows)
        return

    table = Table(title="Spyro Profiles")
    for col in ("Profile", "Target", "Remote path", "Sudo", "Artisan", "Ports"):
        table.add_column(col, overflow="fold")
    for r in rows:
        sudo = "no" if not r["sudo"] else (f"yes ({r['sudo_user']})" if r["sudo_user"] else "yes")
        if r["su"]:
            sudo = sudo.replace("yes", "via su", 1)
        path = r["remote_path"] if r["remote_path_set"] else f"{r['remote_path']} (default)"
        table.add_row(
            escape(str(r["name"])),
            escape(f"{r['user']}@{r['host']}:{r['port']}"),
            escape(str(path)),
            sudo,
            "yes" if r["artisan"] else "no",
            escape(",".join(str(x) for x in r["forwarded_ports"])) or "-",  # type: ignore[attr-defined]
        )
    console.print(table)

# ---------------------------------------------------------------------------
# spyro install — things spyro can set up on this machine
# ---------------------------------------------------------------------------


@click.group()
def cmd_install() -> None:
    """Install spyro add-ons on this machine (currently: AI agent skills)."""


def _interactive_terminal() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


@cmd_install.command(name="ai-skills")
@click.argument("names", nargs=-1)
@click.option("--all", "install_all", is_flag=True, help="Install every skill (asks once unless -f)")
@click.option("--select", "select", is_flag=True, help="Numbered list instead of the TUI; answer '1 3-5' or 'all'")
@click.option("--dest", "dests", type=click.Path(path_type=Path), multiple=True,
              help="Skills directory to write into (repeatable). Default: every detected agent's skills dir")
@click.option("--project", is_flag=True, help="Detect agent dirs in the current directory (.claude/, .agents/, ...) instead of $HOME")
@click.option("--force", "-f", is_flag=True, help="No questions: skip the --all confirmation and overwrite SKILL.md files spyro did not generate")
@click.option("--dry-run", is_flag=True, help="Only show where skills would be written")
def install_ai_skills(
    names: tuple[str, ...], install_all: bool, select: bool, dests: tuple[Path, ...],
    project: bool, force: bool, dry_run: bool,
) -> None:
    """Install Agent Skills (SKILL.md) for spyro commands, generated from the live --help.

    Choose skills one of four ways: no arguments opens a checkbox TUI (arrows, space,
    enter; needs a terminal); NAMES install just those (`run` and `spyro-run` both
    work); `--select` is a numbered prompt; `--all` installs everything after one
    confirmation (`-f` skips it).

    Lets any SKILL.md-aware agent (Claude Code, Codex, Cursor, Gemini CLI, omp, ...) run
    spyro without guessing flags or remote paths. Detected agents: ~/.agents, ~/.claude,
    ~/.codex, ~/.cursor, ~/.omp/agent, ~/.gemini; falls back to ~/.agents/skills.
    Only files spyro generated earlier are overwritten (see --force).
    """
    from .. import skills
    from . import picker

    if sum(map(bool, (names, install_all, select))) > 1:
        raise click.UsageError("use only one of NAMES, --all or --select")

    targets = list(dests) or skills.detect_targets(Path.cwd() if project else Path.home())
    generated = skills.generate()
    ordered = sorted(generated)

    if names:
        try:
            chosen = list(skills.pick_by_name(generated, names))
        except KeyError as exc:
            raise click.UsageError(f"unknown skill {exc.args[0]!r}; available: {', '.join(ordered)}") from None
    elif install_all:
        chosen = ordered
        if not force and not dry_run:
            where = ", ".join(str(t) for t in targets)
            if not click.confirm(f"Install {len(chosen)} skills into {where}?", default=False):
                return
    elif select:
        for i, name in enumerate(ordered, 1):
            console.print(f"{i:2}) {name}")
        answer = click.prompt("Install which? (numbers, ranges like 3-5, or 'all')", default="", show_default=False)
        try:
            chosen = [ordered[i - 1] for i in skills.parse_selection(answer, len(ordered))]
        except ValueError as exc:
            raise click.UsageError(str(exc)) from None
    else:
        if not _interactive_terminal():
            raise click.UsageError("no terminal for the picker; use --all, --select, or skill NAMES")
        picked = picker.pick(ordered, title=f"spyro install ai-skills → {', '.join(str(t) for t in targets)}")
        chosen = picked or []

    if not chosen:
        console.print("Nothing selected.")
        return
    generated = {name: generated[name] for name in chosen}
    if dry_run:
        for t in targets:
            console.print(f"  would write {len(generated)} skills to {escape(str(t))}")
        return
    written, kept = skills.install(targets, generated, force=force)
    for path in written:
        console.print(f"  [green]✓[/green] {escape(str(path))}")
    for path in kept:
        console.print(f"  [yellow]kept[/yellow] {escape(str(path))} (not generated by spyro; use --force)")
    console.print(f"\nInstalled {len(written)} skills into {len(targets)} director{'y' if len(targets) == 1 else 'ies'}.")


# ---------------------------------------------------------------------------
# spyro config — Configuration management
# ---------------------------------------------------------------------------


@click.group()
def cmd_config() -> None:
    """Manage spyro configuration."""
@cmd_config.command(name="validate")
@click.option("--resolve", is_flag=True, help="DNS resolve each host")
def config_validate(resolve: bool) -> None:
    """Validate spyro.toml schema for correctness."""
    from ..utils.config import parse_config, parse_ssh_config

    issues: list[str] = []
    warnings: list[str] = []

    try:
        config = load_config()
    except SystemExit as e:
        console.print(f"[red]✗ Could not load config: {escape(str(e))}[/red]")
        raise SystemExit(1)

    console.print("[bold cyan]Spyro Config Validate[/bold cyan]\n")

    if not config.profiles:
        console.print("[red]No profiles defined in spyro.toml[/red]")
        raise SystemExit(1)

    for name, profile in config.profiles.items():
        console.print(f"[bold]Checking profile:[/bold] {name}")

        # Required fields
        if not profile.host:
            issues.append(f"[{name}] host is required")

        if not profile.user:
            issues.append(f"[{name}] user is required")

        # Port range
        if not (1 <= profile.port <= 65535):
            issues.append(f"[{name}] port {profile.port} out of range (1-65535)")

        # DNS resolution (only when --resolve is passed)
        if resolve and profile.host:
            try:
                socket.getaddrinfo(profile.host, profile.port, type=socket.SOCK_STREAM)
                console.print(f"  [green]  ✓[/green] {profile.host}:{profile.port} resolves")
            except socket.gaierror as e:
                issues.append(f"[{name}] {profile.host}:{profile.port} — {e}")
                console.print(f"  [red]  ✗[/red] {profile.host}:{profile.port} — {escape(str(e))}")

        # SSH key existence
        if profile.key:
            key_path = Path(profile.key).expanduser()
            if not key_path.exists():
                warnings.append(f"[{name}] SSH key not found: {profile.key}")

        # Remote path
        if not profile.remote_path:
            warnings.append(f"[{name}] remote_path is empty")

        # Forwarded ports
        for fp in profile.forwarded_ports:
            if not (1 <= fp <= 65535):
                issues.append(f"[{name}] forwarded_port {fp} out of range (1-65535)")

        # DB config
        if profile.db.name and not profile.db.host:
            warnings.append(f"[{name}] db.host is empty")

    # Duplicate forwarded ports across profiles (the second tunnel gets the next free local port)
    all_ports: dict[int, str] = {}
    for n, prof in config.profiles.items():
        for fp in prof.forwarded_ports:
            if fp in all_ports and all_ports[fp] != n:
                warnings.append(
                    f"Port {fp} forwarded in both '{all_ports[fp]}' and '{n}' "
                    f"(the second tunnel will use another local port)"
                )
            all_ports[fp] = n

    # SSH config integration check
    ssh_config = parse_ssh_config()
    if ssh_config:
        console.print(f"\n  [dim]~/.ssh/config: {len(ssh_config)} Host block(s) parsed[/dim]")
        for name in config.profile_names:
            if name in ssh_config:
                console.print(f"  [green]  ✓[/green] Profile '{name}' matches SSH Host block")
    else:
        console.print("\n  [dim]~/.ssh/config: not found or empty[/dim]")

    # Summary
    console.print(f"\n[bold]Issues:[/bold] {len(issues)}")
    for issue in issues:
        console.print(f"  [red]✗ {issue}[/red]")

    console.print(f"[bold]Warnings:[/bold] {len(warnings)}")
    for warning in warnings:
        console.print(f"  [yellow]⚠ {warning}[/yellow]")

    if not issues and not warnings:
        console.print("\n[green]✓ Configuration looks good[/green]")
    elif not issues:
        console.print("\n[yellow]Configuration valid with warnings[/yellow]")
    else:
        console.print("\n[red]Configuration has errors that must be fixed[/red]")


# ---------------------------------------------------------------------------
# spyro ps — Remote process listing
# ---------------------------------------------------------------------------


@click.command()
@click.option("--profile", "-p", default=None, help="Profile name (auto-detects if only one exists)")
@click.option("--grep", "-g", default="", help="Filter processes (grep pattern)")
@click.option("--json", "json_output", is_flag=True, help="Output as JSON")
def cmd_ps(profile: str | None, grep: str, json_output: bool) -> None:
    """List processes on remote server."""
    profile = resolve_profile(profile)
    config = load_config()
    p = config.get_profile(profile)

    _open_master(p, profile)
    ssh_args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    # `ps aux` for people; a fixed, header-less column set (args last) for JSON.
    ps_cmd = (
        "ps -eo user=,pid=,pcpu=,pmem=,vsz=,rss=,tty=,stat=,args=" if json_output else "ps aux"
    )
    if grep:
        ps_cmd += f" | grep -i -- {safe_quote(grep)} | grep -v -e 'grep -i -- ' -e 'ps -eo user=' -e 'ps aux'"
    ssh_args.append(ps_cmd)

    try:
        result = subprocess.run(ssh_args, capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        console.print("[red]Process list timed out[/red]")
        raise SystemExit(1)
    except FileNotFoundError:
        console.print("[red]ssh not found[/red]")
        raise SystemExit(1)

    output = result.stdout.strip()
    # grep exits 1 when nothing matched; that is not an ssh/ps failure
    if result.returncode != 0 and not (grep and result.returncode == 1 and not result.stderr.strip()):
        stderr = result.stderr.strip()
        if stderr:
            console.print(Text(stderr, style="red"))
        raise SystemExit(result.returncode)

    if not output:
        console.print("[yellow]No matching processes[/yellow]")
        return

    if json_output:
        keys = ("user", "pid", "cpu", "mem", "vsz", "rss", "tty", "stat", "command")
        entries = [
            dict(zip(keys, line.split(None, 8)))
            for line in output.splitlines()
            if len(line.split(None, 8)) == 9
        ]
        _emit_json(entries)
    else:
        for line in output.splitlines():
            _remote(line)


# ---------------------------------------------------------------------------
# spyro env — Remote environment management
# ---------------------------------------------------------------------------


@click.group()
def cmd_env() -> None:
    """Manage remote environment files.

    Values are never printed: `keys`/`has` show key names, edits show a redacted diff.
    On `artisan = true` profiles every write is followed by config:cache (when the
    config is cached), horizon:terminate (when installed), queue:restart and
    octane:reload (when installed), so the app picks it up; --no-reload skips that.
    """


@cmd_env.command()
@_profile_option
def diff(profile: str) -> None:
    """Compare local .env with remote .env."""
    import difflib

    config = load_config()
    p = config.get_profile(profile)

    # Pull remote .env
    console.print(f"[cyan]Fetching remote .env from {p.host}...[/cyan]")
    from ..utils.keychain import prompt_for_credential

    remote_text = fetch_remote_file(
        p, f"{p.remote_path}/.env", password=prompt_for_credential(profile, p.user)
    )
    if remote_text is None:
        raise click.ClickException("Failed to pull remote .env")

    # Read local .env
    local_path = Path.cwd() / ".env"
    if not local_path.exists():
        console.print("[yellow]No local .env found — showing remote keys only (values hidden):[/yellow]")
        for line in redact_env(remote_text):
            _remote(line)
        return

    local_text = local_path.read_text(encoding="utf-8")

    # Values are secrets: diff the redacted text, marking keys whose value differs
    diff = list(difflib.unified_diff(
        [l + "\n" for l in redact_env(local_text, remote_text, "local")],
        [l + "\n" for l in redact_env(remote_text, local_text, "remote")],
        fromfile=f"{local_path.name} (local, values hidden)",
        tofile=f".env ({p.host} remote, values hidden)",
        lineterm="",
    ))

    if not diff:
        console.print("[green]✓ Local and remote .env are identical[/green]")
        return

    for line in diff:
        line = line.rstrip("\n")
        if line.startswith("+") and not line.startswith("+++"):
            style = "green"
        elif line.startswith("-") and not line.startswith("---"):
            style = "red"
        elif line.startswith("@@"):
            style = "cyan"
        else:
            style = ""
        console.print(Text(line, style=style), soft_wrap=True)


@cmd_env.command()
@_profile_option
@click.argument("source", default=".env", required=False)
def push(profile: str, source: str) -> None:
    """Push local .env file to remote server.

    A .env that does not exist yet is created as the profile's sudo_user.
    """
    from ..core.pty_engine import _scp_target

    src = Path(source).expanduser().resolve()
    if not src.exists():
        raise click.ClickException(f"Local file not found: {source}")

    config = load_config()
    p = config.get_profile(profile)

    remote_dest = f"{p.remote_path}/.env"
    remote_scp = _scp_target(remote_dest, p.host, p.user)

    scp_args = build_scp_args(
        src=str(src),
        dest=remote_scp,
        host=p.host,
        user=p.user,
        port=p.port,
        key=p.key,
        recursive=False,
    )

    from ..utils.keychain import prompt_for_credential
    ssh_pw = prompt_for_credential(profile, p.user)

    runner = PTYRunner()
    err_console.print(f"[cyan]Uploading {source} to {p.host}:{remote_dest}...[/cyan]")
    if owner := _app_owner(p, remote_dest):  # a new .env must be the app user's, not the SSH user's
        ec = _sudo_copy_to_remote(str(src), remote_dest, False, profile, p, runner, ssh_pw, 30.0, owner=owner, quiet=True)
    else:
        ec = runner.run(scp_args, password=ssh_pw, timeout=30.0)

    if ec == 0:
        console.print(f"[green]✓ .env pushed to {profile}[/green]")
    else:
        raise click.ClickException(f"Push failed (exit code: {ec})")



# ---------------------------------------------------------------------------
# spyro env keys/has/set/add/replace/unset/backups/restore: key-level editing.
# Values never reach argv, stdout or logs: content travels by file (scp) and
# base64 (fetch), every diff is redacted.
# ---------------------------------------------------------------------------

# Prints the resolved path, W/R (writable by the SSH user), then the file as base64:
# the PTY strips escapes and CRLF, so plain `cat` is not byte-exact.
_ENV_READ = (
    'real=$(readlink -f -- "$1") && [ -f "$real" ] || { echo "spyro: no such file: $1" >&2; exit 2; }; '
    'printf "SPYRO-REAL %s\\n" "$real"; '
    'if [ -w "$real" ] && [ -w "$(dirname -- "$real")" ]; then echo SPYRO-W; else echo SPYRO-R; fi; '
    'base64 <"$real"'
)

# Compare-and-swap install: back up, write a temp file in the same dir, rename over.
_ENV_WRITE = r'''set -eu
real=$1 staged=$2 expect=$3 want=$4 ts=$5 keep=$6
trap 'rm -f "$staged" "${tmp:-}"' EXIT
h() { if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi | cut -d" " -f1; }
exec 9<"$real"
if command -v flock >/dev/null 2>&1; then flock -w 10 9 || { echo SPYRO-LOCKED; exit 5; }; fi
[ "$(h <"$real")" = "$expect" ] || { echo SPYRO-CONFLICT; exit 3; }
[ "$(h <"$staged")" = "$want" ] || { echo SPYRO-CORRUPT; exit 4; }
bak="$real.spyro-bak.$ts"; [ -e "$bak" ] && bak="$bak-$$"
cp -p "$real" "$bak"
tmp=$(mktemp "$(dirname "$real")/.env.spyro.XXXXXX")
cp -p "$real" "$tmp"
cat "$staged" >"$tmp"
mv -f "$tmp" "$real"
ls -1 "$real".spyro-bak.* | sort -r | tail -n +$((keep+1)) | while IFS= read -r f; do rm -f -- "$f"; done
'''

_ENV_KEEP_BACKUPS = 10


def _env_path(p: "ProfileConfig", file: str) -> str:
    if file not in p.env_files:
        raise click.UsageError(f"--file {file} is not in env_files for this profile ({', '.join(p.env_files)})")
    return f"{p.remote_path}/{file}"


def _env_read(p: "ProfileConfig", path: str, ssh_pw: str) -> tuple[str, bool, bytes]:
    """``(resolved path, writable by the SSH user, exact bytes)`` of a remote file."""
    import base64
    import re

    lines: list[str] = []
    args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    args.append(f"sh -c {safe_quote(_ENV_READ)} sh {safe_quote(path)}")
    ec = PTYRunner().run(args, password=ssh_pw, on_output=lines.append, timeout=30)
    real = next((l[len("SPYRO-REAL "):] for l in lines if l.startswith("SPYRO-REAL ")), None)
    if ec != 0 or real is None:
        for line in lines:
            _remote(line, "  ")
        raise click.ClickException(f"Could not read {path} (exit code: {ec})")
    start = lines.index(f"SPYRO-REAL {real}") + 2
    writable = lines[start - 1] == "SPYRO-W"
    b64 = "".join(l for l in lines[start:] if re.fullmatch(r"[A-Za-z0-9+/=]+", l))
    return real, writable, base64.b64decode(b64)


def _env_write(
    p: "ProfileConfig", profile: str, real: str, old: bytes, new: bytes, writable: bool, ssh_pw: str,
) -> None:
    """Atomically replace *real* with *new*, only if it still holds *old*."""
    import hashlib
    import tempfile
    from datetime import datetime, timezone
    from ..core.pty_engine import _scp_target

    if not writable and not p.sudo:
        raise click.ClickException(f"{real} is not writable by {p.user}; set sudo = true for this profile")
    runner = PTYRunner()
    staged = f".spyro-env-{uuid.uuid4().hex}"  # in the SSH user's home; mode 0600 from the local file
    fd, local = tempfile.mkstemp(prefix="spyro-env-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(new)
        scp = build_scp_args(src=local, dest=_scp_target(staged, p.host, p.user),
                             host=p.host, user=p.user, port=p.port, key=p.key, recursive=False)
        if runner.run(scp, password=ssh_pw, timeout=60) != 0:
            raise click.ClickException("Upload failed; the remote file was not changed")
    finally:
        os.unlink(local)

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rest = " ".join(safe_quote(a) for a in (
        hashlib.sha256(old).hexdigest(), hashlib.sha256(new).hexdigest(), ts, str(_ENV_KEEP_BACKUPS),
    ))
    # $HOME expands in the login shell, before any sudo. Under su the whole line
    # runs in root's shell, where $HOME is root's: use the directory su was
    # started in, which is still the SSH user's home.
    home = '"$PWD"' if p.su and not writable else '"$HOME"'
    inner = f'sh -c {safe_quote(_ENV_WRITE)} sh {safe_quote(real)} {home}/{staged} {rest}'
    args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    creds: dict[str, object] = {"sudo_password": ""}
    if not writable:
        args.insert(1, "-t")
        inner, creds = _escalated(p, profile, "sudo " + inner)
    args.append(inner)
    out: list[str] = []
    ec = runner.run(args, password=ssh_pw, **creds, on_output=out.append, timeout=60)
    if ec == 3:
        raise click.ClickException(f"{real} changed since it was read; nothing written. Run the command again.")
    if ec != 0:
        for line in out:
            _remote(line, "  ")
        raise click.ClickException(f"Write failed (exit code: {ec}); {real} was not changed")


def _env_redacted_diff(old: str, new: str) -> list[str]:
    import difflib

    return [l.rstrip("\n") for l in difflib.unified_diff(
        [l + "\n" for l in redact_env(old, new, "old")],
        [l + "\n" for l in redact_env(new, old, "new")],
        "before (values hidden)", "after (values hidden)", n=1,
    )]


def _env_reload(p: "ProfileConfig", profile: str, ssh_pw: str) -> None:
    """Make Laravel pick up the new .env: rebuild a cached config, restart workers gracefully.

    Cached config (bootstrap/cache/config.php) means .env is never read; queue/Horizon/Octane
    workers keep the old values until they restart (Supervisor brings them back).
    """
    sp = _sudo_prefix(p)
    art = f"{sp}php artisan"
    script = (
        f"{_capistrano_cd(p.remote_path)} || exit 1; "
        f"if [ -f bootstrap/cache/config.php ]; then echo '> config:cache'; {art} config:cache || exit 1; fi; "
        f"if [ -d vendor/laravel/horizon ]; then echo '> horizon:terminate'; {art} horizon:terminate || exit 1; fi; "
        f"echo '> queue:restart'; {art} queue:restart || exit 1; "
        f"if [ -d vendor/laravel/octane ]; then echo '> octane:reload'; {art} octane:reload || true; fi"
    )
    args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    creds: dict[str, object] = {"sudo_password": ""}
    if sp:
        args.insert(1, "-t")
        script, creds = _escalated(p, profile, script)
    args.append(script)
    err_console.print("[cyan]Reloading Laravel so the change is picked up...[/cyan]")
    ec = PTYRunner().run(
        args, password=ssh_pw, **creds,
        on_output=lambda line: err_console.print(Text("  " + line), soft_wrap=True), timeout=120,
    )
    if ec != 0:
        raise click.ClickException(
            f"The env file was written, but the Laravel reload failed (exit code: {ec}). "
            f"Run it by hand: spyro artisan config:cache / queue:restart -p {profile}"
        )


def _env_apply(
    profile: str, file: str, edit: Callable[[list], list[dict]], *,
    dry_run: bool, yes: bool, as_json: bool, force: bool, no_reload: bool = False,
) -> None:
    """Fetch, edit in memory, validate, show a redacted diff, confirm, write."""
    from ..utils import envedit
    from ..utils.keychain import prompt_for_credential

    p = load_config().get_profile(profile)
    path = _env_path(p, file)
    ssh_pw = prompt_for_credential(profile, p.user)
    real, writable, old_b = _env_read(p, path, ssh_pw)
    try:
        old = old_b.decode("utf-8")
    except UnicodeDecodeError:
        raise click.ClickException(f"{real} is not UTF-8 text") from None
    doc = envedit.parse(old)
    if (bad := envedit.problems(doc)) and not force:
        raise click.ClickException(f"{real} does not parse ({'; '.join(bad)}); fix it first or pass --force")
    changes = edit(doc)
    new = envedit.serialize(doc)
    if new and not new.endswith("\n"):
        new += "\r\n" if "\r\n" in new else "\n"

    # Read back: no new parse errors or duplicates, every touched key holds its intended value
    after = envedit.parse(new)
    if len(envedit.problems(after)) > len(envedit.problems(doc)):
        raise click.ClickException("Edit would produce an unparseable file; nothing written")
    for c in changes:
        hits = envedit.find(after, c["key"])
        if "value" in c and (len(hits) != c.get("count", 1)
                             or any(envedit.decode(envedit.raw_value(after[i])) != c["value"] for i in hits)):
            raise click.ClickException(f"{c['key']} would not read back as intended; nothing written")
        if c["action"] == "unhidden" and len(hits) != 1:
            raise click.ClickException(f"{c['key']} would not be set exactly once; nothing written")
        if c["action"] in ("removed", "hidden") and hits:
            raise click.ClickException(f"{c['key']} would still be set; nothing written")

    summary = [{"key": c["key"], "action": c["action"]} for c in changes]
    if new == old:
        if as_json:
            _emit_json({"file": real, "changes": summary, "written": False})
        else:
            console.print("[green]No change[/green]")
        return
    diff = _env_redacted_diff(old, new)
    if not as_json:
        for line in diff:
            style = "green" if line[:1] == "+" else "red" if line[:1] == "-" else "cyan" if line[:2] == "@@" else ""
            console.print(Text(line, style=style), soft_wrap=True)
    written = False
    if not dry_run:
        if not yes:
            if not sys.stdin.isatty():
                raise click.UsageError("Not a terminal: pass --yes to write, or --dry-run to preview")
            if not click.confirm(f"Write {real} on {p.host}?", default=False):
                raise SystemExit(1)
        _env_write(p, profile, real, old_b, new.encode("utf-8"), writable, ssh_pw)
        written = True
        if p.artisan and not no_reload:
            _env_reload(p, profile, ssh_pw)
    if as_json:
        _emit_json({"file": real, "changes": summary, "diff": diff, "written": written})
    elif written:
        console.print(f"[green]✓ {real} updated (backup kept next to it; `spyro env restore -p {profile}`)[/green]")


def _env_value(stdin: bool, from_file: str | None, from_local_env: str | None, gen: str | None) -> str:
    """The new value from exactly one non-argv source."""
    from ..utils import envedit

    given = [x for x in (stdin, from_file, from_local_env, gen) if x]
    if len(given) > 1:
        raise click.UsageError("Use only one of --stdin, --from-file, --from-local-env, --generate")
    if stdin:
        v = sys.stdin.read()
        return v[:-1] if v.endswith("\n") else v
    if from_file:
        v = Path(from_file).expanduser().read_text(encoding="utf-8")
        return v[:-1] if v.endswith("\n") else v
    if from_local_env:
        if from_local_env not in os.environ:
            raise click.UsageError(f"Local environment variable {from_local_env} is not set")
        return os.environ[from_local_env]
    if gen:
        try:
            return envedit.generate(gen)
        except ValueError as e:
            raise click.UsageError(f"--generate: {e}") from None
    if not sys.stdin.isatty():
        raise click.UsageError("No value: use --stdin, --from-file, --from-local-env or --generate")
    return click.prompt("Value", hide_input=True, confirmation_prompt=True, default="", show_default=False)


def _env_one(doc: list, key: str, all_: bool) -> list[int]:
    from ..utils import envedit

    hits = envedit.find(doc, key)
    if len(hits) > 1 and not all_:
        lines = ", ".join(str(doc[i].line) for i in hits)
        raise click.ClickException(
            f"{key} is defined {len(hits)} times (lines {lines}); the last one wins. Pass --all to edit every one."
        )
    return hits


def _env_write_options(f):
    for opt in reversed([
        click.option("--profile", "-p", required=True, help="Profile name"),
        click.option("--file", "file", default=".env", show_default=True, help="Env file (must be in env_files)"),
        click.option("--dry-run", is_flag=True, help="Show the redacted diff, write nothing"),
        click.option("--yes", "-y", is_flag=True, help="Do not ask for confirmation (required without a terminal)"),
        click.option("--json", "as_json", is_flag=True, help="Machine-readable result (values still hidden)"),
        click.option("--all", "all_", is_flag=True, help="Edit every occurrence of a duplicated key"),
        click.option("--force", is_flag=True, help="Edit even if the file has parse errors"),
        click.option("--no-reload", is_flag=True,
                     help="Laravel: skip config:cache (when cached), horizon:terminate, queue:restart, octane:reload"),
    ]):
        f = opt(f)
    return f


def _env_value_options(f):
    for opt in reversed([
        click.option("--stdin", is_flag=True, help="Read the value from stdin (one trailing newline dropped)"),
        click.option("--from-file", type=click.Path(exists=True, dir_okay=False), help="Read the value from a file"),
        click.option("--from-local-env", metavar="NAME", help="Take the value from a local environment variable"),
        click.option("--generate", "gen", metavar="SPEC",
                     help="Generate a random value: N[:hex|base64|alnum] (N bytes; N chars for alnum) or laravel-key"),
        click.option("--after", metavar="KEY", help="Place a new key after this one"),
    ]):
        f = opt(f)
    return f


def _env_key(key: str) -> str:
    import re

    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", key):
        raise click.UsageError(f"Invalid key name: {key!r} (values are never arguments; see --stdin)")
    return key


@cmd_env.command("set")
@_env_write_options
@_env_value_options
@click.argument("key")
def env_set(profile, file, dry_run, yes, as_json, all_, force, no_reload, stdin, from_file, from_local_env, gen, after, key):
    """Update KEY, or add it if it is not set. The value never goes on the command line.

    Only active lines are changed; a commented-out `# KEY=` is left alone and a
    new KEY goes right after it (else at the end of the file, or after --after).

    \b
      spyro env set -p prod MAIL_PASSWORD                 # hidden prompt, asked twice
      op read op://vault/stripe | spyro env set -p prod STRIPE_SECRET --stdin -y
      spyro env set -p prod APP_KEY --generate laravel-key --dry-run
    """
    from ..utils import envedit

    key = _env_key(key)
    value = _env_value(stdin, from_file, from_local_env, gen)

    def edit(doc):
        hits = _env_one(doc, key, all_)
        enc = envedit.encode(value)
        for i in hits:
            envedit.set_value(doc, i, enc)
        if not hits:
            try:
                envedit.insert(doc, key, enc, after)
            except KeyError:
                raise click.ClickException(f"--after {after}: no such key") from None
        return [{"key": key, "action": "replaced" if hits else "added", "value": value, "count": max(len(hits), 1)}]

    _env_apply(profile, file, edit, dry_run=dry_run, yes=yes, as_json=as_json, force=force, no_reload=no_reload)


def _env_drop(action: str, keys: tuple[str, ...], all_: bool):
    """Edit that removes (``removed``) or comments out (``hidden``) each key's active line(s)."""
    from ..utils import envedit

    keys = [_env_key(k) for k in keys]

    def edit(doc):
        changes = []
        for key in keys:
            hits = _env_one(doc, key, all_)
            if not hits and action == "hidden" and envedit.find_hidden(doc, key):
                changes.append({"key": key, "action": "already hidden"})
                continue
            if not hits:
                raise click.ClickException(f"{key} is not set")
            for i in reversed(hits):
                (envedit.remove if action == "removed" else envedit.hide)(doc, i)
            changes.append({"key": key, "action": action})
        return changes

    return edit


@cmd_env.command("unset")
@_env_write_options
@click.argument("keys", nargs=-1, required=True)
def env_unset(profile, file, dry_run, yes, as_json, all_, force, no_reload, keys):
    """Delete KEY(s) from the remote env file (`hide` comments them out instead)."""
    _env_apply(profile, file, _env_drop("removed", keys, all_),
               dry_run=dry_run, yes=yes, as_json=as_json, force=force, no_reload=no_reload)


_hidden_alias(cmd_env, env_unset, "remove")


@cmd_env.command("hide")
@_env_write_options
@click.argument("keys", nargs=-1, required=True)
def env_hide(profile, file, dry_run, yes, as_json, all_, force, no_reload, keys):
    """Comment KEY(s) out (`# KEY=...`) so `unhide` can bring them back. Already hidden is a no-op."""
    _env_apply(profile, file, _env_drop("hidden", keys, all_),
               dry_run=dry_run, yes=yes, as_json=as_json, force=force, no_reload=no_reload)


@cmd_env.command("unhide")
@_env_write_options
@click.option("--line", type=int, help="Which commented-out KEY to restore when there are several")
@click.argument("key")
def env_unhide(profile, file, dry_run, yes, as_json, all_, force, no_reload, line, key):
    """Uncomment a hidden `# KEY=...` line. Refused while KEY is set (it would be duplicated)."""
    from ..utils import envedit

    key = _env_key(key)

    def edit(doc):
        if active := envedit.find(doc, key):
            raise click.ClickException(
                f"{key} is already set (line {doc[active[-1]].line}); `env unset` it first or `env set` it"
            )
        hidden = envedit.find_hidden(doc, key)
        if line is not None:
            hidden = [i for i in hidden if doc[i].line == line]
        if not hidden:
            raise click.ClickException(f"No commented-out {key}" + (f" on line {line}" if line else ""))
        if len(hidden) > 1:
            lines = ", ".join(str(doc[i].line) for i in hidden)
            raise click.ClickException(f"{key} is commented out {len(hidden)} times (lines {lines}); pick one with --line")
        envedit.unhide(doc, hidden[0])
        return [{"key": key, "action": "unhidden"}]

    _env_apply(profile, file, edit, dry_run=dry_run, yes=yes, as_json=as_json, force=force, no_reload=no_reload)


def _env_load(profile: str, file: str):
    from ..utils import envedit
    from ..utils.keychain import prompt_for_credential

    p = load_config().get_profile(profile)
    real, _, data = _env_read(p, _env_path(p, file), prompt_for_credential(profile, p.user))
    return envedit.parse(data.decode("utf-8", "replace"))


@cmd_env.command("keys")
@_profile_option
@click.option("--file", "file", default=".env", show_default=True, help="Env file (must be in env_files)")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable output")
def env_keys(profile, file, as_json):
    """List the keys in the remote env file (names and line numbers only)."""
    found = [{"line": e.line, "key": e.key} for e in _env_load(profile, file) if e.key]
    if as_json:
        _emit_json(found)
        return
    for k in found:
        _remote(f"{k['line']:>4}  {k['key']}")


@cmd_env.command("has")
@_profile_option
@click.option("--file", "file", default=".env", show_default=True, help="Env file (must be in env_files)")
@click.argument("key")
def env_has(profile, file, key):
    """Exit 0 if KEY is set (prints `KEY: set` or `KEY: empty`), 1 if it is not."""
    from ..utils import envedit

    doc = _env_load(profile, file)
    hits = envedit.find(doc, _env_key(key))
    if not hits:
        raise SystemExit(1)
    empty = envedit.decode(envedit.raw_value(doc[hits[-1]])) == ""
    _remote(f"{key}: {'empty' if empty else 'set'}")


@cmd_env.command("backups")
@_profile_option
@click.option("--file", "file", default=".env", show_default=True, help="Env file (must be in env_files)")
def env_backups(profile, file):
    """List the backups spyro keeps next to the env file (newest first)."""
    from ..utils.keychain import prompt_for_credential

    p = load_config().get_profile(profile)
    args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
    script = (
        'real=$(readlink -f -- "$1") || exit 2; for f in "$real".spyro-bak.*; do [ -e "$f" ] || continue; '
        'printf "%s %s\\n" "${f##*.spyro-bak.}" "$(wc -c <"$f" | tr -d " ")"; done | sort -r'
    )
    args.append(f"sh -c {safe_quote(script)} sh {safe_quote(_env_path(p, file))}")
    out: list[str] = []
    ec = PTYRunner().run(args, password=prompt_for_credential(profile, p.user), on_output=out.append, timeout=30)
    if ec != 0:
        raise click.ClickException(f"Could not list backups (exit code: {ec})")
    if not out:
        console.print("[dim]No backups[/dim]")
    for line in out:
        bid, _, size = line.partition(" ")
        _remote(f"{bid}  {size} bytes")


@cmd_env.command("restore")
@_profile_option
@click.option("--file", "file", default=".env", show_default=True, help="Env file (must be in env_files)")
@click.option("--dry-run", is_flag=True, help="Show the redacted diff, write nothing")
@click.option("--yes", "-y", is_flag=True, help="Do not ask for confirmation (required without a terminal)")
@click.option("--no-reload", is_flag=True, help="Laravel: skip the config:cache / worker restart after restoring")
@click.argument("backup_id", required=False)
def env_restore(profile, file, dry_run, yes, no_reload, backup_id):
    """Roll the env file back to a backup (default: the newest). The current file is backed up first."""
    import re
    from ..utils.keychain import prompt_for_credential

    p = load_config().get_profile(profile)
    ssh_pw = prompt_for_credential(profile, p.user)
    real, writable, old = _env_read(p, _env_path(p, file), ssh_pw)
    if backup_id is None:
        out: list[str] = []
        args = build_ssh_args(host=p.host, user=p.user, port=p.port, key=p.key)
        args.append(f"ls -1 -- {safe_quote(real)}.spyro-bak.* 2>/dev/null | sort -r | head -n 1")
        PTYRunner().run(args, password=ssh_pw, on_output=out.append, timeout=30)
        if not out or ".spyro-bak." not in out[0]:
            raise click.ClickException("No backups")
        backup_id = out[0].rsplit(".spyro-bak.", 1)[1]
    if not re.fullmatch(r"[0-9TZ-]+", backup_id):
        raise click.UsageError(f"Invalid backup id: {backup_id}")
    _, _, data = _env_read(p, f"{real}.spyro-bak.{backup_id}", ssh_pw)
    for line in _env_redacted_diff(old.decode("utf-8", "replace"), data.decode("utf-8", "replace")):
        _remote(line)
    if data == old:
        console.print("[green]Already identical[/green]")
        return
    if dry_run:
        return
    if not yes:
        if not sys.stdin.isatty():
            raise click.UsageError("Not a terminal: pass --yes to restore")
        if not click.confirm(f"Restore {real} from {backup_id}?", default=False):
            raise SystemExit(1)
    _env_write(p, profile, real, old, data, writable, ssh_pw)
    console.print(f"[green]✓ {real} restored from {backup_id}[/green]")
    if p.artisan and not no_reload:
        _env_reload(p, profile, ssh_pw)
