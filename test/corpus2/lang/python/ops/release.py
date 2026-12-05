#!/usr/bin/env python3
"""Push a release tarball to the app hosts and flip the ``current`` symlink.

    python ops/release.py --hosts app1.internal,app2.internal \
        --tarball dist/billing-api-1.42.0.tar.gz

Auth is the deploy key on the CI runner (~/.ssh/deploy_ed25519 by default).
Host keys must already be in known_hosts: an unknown host aborts the release.
"""
from __future__ import annotations

import argparse
import os
import posixpath
import sys
import time
from pathlib import Path

import paramiko

DEFAULT_KEY = "~/.ssh/deploy_ed25519"
DEFAULT_USER = "deploy"
REMOTE_ROOT = "/srv/billing-api"


def load_deploy_key(path: str) -> paramiko.PKey:
    passphrase = os.environ.get("DEPLOY_KEY_PASSPHRASE") or None
    return paramiko.Ed25519Key.from_private_key_file(os.path.expanduser(path), password=passphrase)


def connect(host: str, user: str, key: paramiko.PKey) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    known = os.path.expanduser("~/.ssh/known_hosts")
    if os.path.exists(known):
        client.load_host_keys(known)
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(
        host,
        username=user,
        pkey=key,
        look_for_keys=False,
        allow_agent=False,
        timeout=15,
    )
    return client


def run(client: paramiko.SSHClient, cmd: str) -> str:
    _, stdout, stderr = client.exec_command(cmd)
    status = stdout.channel.recv_exit_status()
    if status != 0:
        raise RuntimeError(f"{cmd!r} exited {status}: {stderr.read().decode().strip()}")
    return stdout.read().decode()


def release(host: str, user: str, key: paramiko.PKey, tarball: Path) -> str:
    stamp = time.strftime("%Y%m%d%H%M%S")
    target = posixpath.join(REMOTE_ROOT, "releases", stamp)
    with connect(host, user, key) as client:
        run(client, f"mkdir -p {target}")
        with client.open_sftp() as sftp:
            sftp.put(str(tarball), posixpath.join(target, tarball.name))
        run(client, f"tar -xzf {target}/{tarball.name} -C {target}")
        run(client, f"ln -sfn {target} {REMOTE_ROOT}/current")
        run(client, "sudo systemctl reload billing-api")
    return stamp


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hosts", required=True, help="comma-separated host names")
    parser.add_argument("--tarball", required=True, type=Path)
    parser.add_argument("--user", default=DEFAULT_USER)
    parser.add_argument("--key", default=os.environ.get("DEPLOY_KEY_PATH", DEFAULT_KEY))
    args = parser.parse_args(argv)

    if not args.tarball.is_file():
        parser.error(f"{args.tarball} does not exist")

    key = load_deploy_key(args.key)
    failed = []
    for host in [h.strip() for h in args.hosts.split(",") if h.strip()]:
        try:
            stamp = release(host, args.user, key, args.tarball)
            print(f"{host}: released {args.tarball.name} as {stamp}")
        except (paramiko.SSHException, OSError, RuntimeError) as exc:
            print(f"{host}: FAILED: {exc}", file=sys.stderr)
            failed.append(host)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
