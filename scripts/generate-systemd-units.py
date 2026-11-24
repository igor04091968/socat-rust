#!/usr/bin/env python3
"""Generate isolated systemd units from socat-rust TOML relay profiles."""
from __future__ import annotations

import argparse
import grp
import os
import pathlib
import pwd
import sys
import tomllib


UNIT = """[Unit]
Description=socat-rust relay {name}
After=network-online.target
Wants=network-online.target

[Service]
Slice=socat-rust.slice
Type=simple
User={uid}
Group={uid}
ExecStart=/usr/local/sbin/socat-rust --config /etc/socat-rust/relays.toml --relay {name}
Restart=on-failure
RestartSec=2s
TimeoutStopSec=10s
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
StateDirectory=socat-rust
ProtectProc=invisible
ProtectHome=true
RestrictAddressFamilies=AF_INET AF_INET6
LogsDirectory=socat-rust
LogsDirectoryMode=0750
ReadWritePaths=/var/log/socat-rust
ReadWritePaths=/run/socat-rust{extra_paths}
LimitNOFILE=4096

[Install]
WantedBy=multi-user.target
"""


def require_account(name: str, uid: int) -> list[str]:
    """Units use User=/Group=<uid>; systemd needs both entries to exist."""
    problems: list[str] = []
    try:
        pwd.getpwuid(uid)
    except KeyError:
        problems.append(
            f"{name}: uid {uid} has no passwd entry; "
            f"create it with: useradd -u {uid} -M -s /usr/sbin/nologin {name}"
        )
    try:
        grp.getgrgid(uid)
    except KeyError:
        problems.append(
            f"{name}: gid {uid} has no group entry; "
            f"create it with: groupadd -g {uid} {name} "
            f"and set it with: usermod -g {uid} {name}"
        )
    return problems


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=pathlib.Path)
    parser.add_argument("output_dir", type=pathlib.Path)
    parser.add_argument(
        "--allow-missing-accounts",
        action="store_true",
        help="generate units even when uid/gid entries are missing (prints warnings)",
    )
    args = parser.parse_args()
    data = tomllib.loads(args.config.read_text(encoding="utf-8"))
    relays = data.get("relay", [])
    if not relays:
        raise SystemExit("configuration contains no relay profiles")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    problems: list[str] = []
    for relay in relays:
        name = relay["name"]
        uid = relay.get("uid")
        if uid is None:
            raise SystemExit(f"{name}: uid is required for systemd generation")
        if not isinstance(uid, int) or uid < 1:
            raise SystemExit(f"{name}: uid must be a positive integer")
        problems.extend(require_account(name, uid))
        extra_paths = ""
        log_file = relay.get("log_file")
        if log_file:
            parent = pathlib.PurePath(log_file).parent
            extra_paths = f"\nReadWritePaths={parent}"
        path = args.output_dir / f"socat-rust-{name}.service"
        path.write_text(
            UNIT.format(name=name, uid=uid, extra_paths=extra_paths), encoding="utf-8"
        )
        os.chmod(path, 0o644)
        print(path)
    if problems:
        if args.allow_missing_accounts:
            for problem in problems:
                print(f"warning: {problem}", file=sys.stderr)
        else:
            raise SystemExit(
                "missing accounts:\n" + "\n".join(problems)
                + "\nrerun with --allow-missing-accounts to generate anyway"
            )


if __name__ == "__main__":
    main()
