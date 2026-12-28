#!/usr/bin/env python3
# Copyright (c) 2026 Peter Thomas
# SPDX-License-Identifier: MIT
"""Discord vault-privileged adapter — the mailbox bot.

The privileged half of the least-privilege two-bot deployment (see
../TOPOLOGY.md): this bot's token stays in the Muse credential vault,
requests carry a host-locked surrogate, and the main agent runs this
helper on ask — reading history and posting directly, with a human
in the loop. A vaulted token cannot hold a gateway connection, so
there is no doorbell here; that is the resident companion's job
(monitor.py), a separate bot in a separate process.

Usage:
  vault_privileged.py me                        GET /users/@me (bot identity)
  vault_privileged.py guilds                    GET /users/@me/guilds
  vault_privileged.py channels <guild_id>       GET /guilds/<id>/channels
  vault_privileged.py history <channel_id> [n]  GET /channels/<id>/messages?limit=n
  vault_privileged.py post <channel_id> <text>  POST /channels/<id>/messages
  vault_privileged.py dm-open <user_id>         POST /users/@me/channels

Configuration (all optional; defaults preserve the standalone
behaviour): --config PATH (or $MUSE_DISCORD_VAULT_CONFIG) reads a
settings file whose role declaration must be vault-privileged —
`connector:` names the vault connector (default custom.discord-bot)
and `allowed_channels:` lists the only channels post may target.
--connector NAME and --allowed-channels id,id override the file.

Outbound safeguards on post, always on: a secret-shape scan refuses
token-shaped text, allowed_mentions is locked to {"parse": []}, and
a configured channel allowlist is a hard gate.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common  # noqa: E402

ROLE = "vault-privileged"


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        flags, args = _common.split_flags(
            argv, ("--config", "--connector", "--allowed-channels"))
        allowed = None
        if "allowed_channels" in flags:
            allowed = [c.strip() for c in
                       flags["allowed_channels"].split(",") if c.strip()]
        cfg = _common.resolve(
            ROLE,
            config_path=flags.get("config") or os.environ.get(
                "MUSE_DISCORD_VAULT_CONFIG"),
            connector=flags.get("connector"),
            allowed_channels=allowed)
    except _common.Refused as e:
        print(str(e), file=sys.stderr)
        return 2
    connector = cfg["connector"]

    try:
        if args == ["me"]:
            result = _common.call("GET", "/users/@me", connector)
        elif args == ["guilds"]:
            result = _common.call("GET", "/users/@me/guilds", connector)
        elif len(args) == 2 and args[0] == "channels" and args[1].isdigit():
            result = _common.call("GET", f"/guilds/{args[1]}/channels",
                                  connector)
        elif len(args) in (2, 3) and args[0] == "history" \
                and args[1].isdigit():
            limit = int(args[2]) if len(args) == 3 else 20
            result = _common.call(
                "GET", f"/channels/{args[1]}/messages?limit={limit}",
                connector)
        elif len(args) >= 3 and args[0] == "post" and args[1].isdigit():
            _common.check_channel(args[1], cfg["allowed_channels"])
            result = _common.call(
                "POST", f"/channels/{args[1]}/messages", connector,
                _common.post_body(" ".join(args[2:])))
        elif len(args) == 2 and args[0] == "dm-open" and args[1].isdigit():
            result = _common.call("POST", "/users/@me/channels", connector,
                                  {"recipient_id": args[1]})
        else:
            print(__doc__.strip(), file=sys.stderr)
            return 2
    except _common.Refused as e:
        print(str(e), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
