#!/usr/bin/env python3
# Copyright (c) 2026 Peter Thomas
# SPDX-License-Identifier: MIT
"""Discord OAuth identity reader — read-only, on ask.

The oauth-reader role (see ../TOPOLOGY.md): the owner's own Discord
identity through a vaulted OAuth token (identify + guilds scopes) —
profile, servers, member info, linked accounts. It answers "who is
my owner in Discord" questions the bots cannot, and it cannot post:
every route here is a GET, by construction.

Usage:
  oauth_reader.py me                  GET /users/@me
  oauth_reader.py guilds              GET /users/@me/guilds
  oauth_reader.py connections         GET /users/@me/connections
  oauth_reader.py member <guild_id>   GET /users/@me/guilds/<guild_id>/member

Configuration (all optional): --config PATH (or
$MUSE_DISCORD_OAUTH_CONFIG) reads a settings file whose role
declaration must be oauth-reader — `connector:` names the vault
connector (default custom.discord). --connector NAME overrides it.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common  # noqa: E402

ROLE = "oauth-reader"

ROUTES = {
    "me": "/users/@me",
    "guilds": "/users/@me/guilds",
    "connections": "/users/@me/connections",
}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        flags, args = _common.split_flags(argv, ("--config", "--connector"))
        cfg = _common.resolve(
            ROLE,
            config_path=flags.get("config") or os.environ.get(
                "MUSE_DISCORD_OAUTH_CONFIG"),
            connector=flags.get("connector"))
    except _common.Refused as e:
        print(str(e), file=sys.stderr)
        return 2

    if len(args) == 2 and args[0] == "member" and args[1].isdigit():
        path = f"/users/@me/guilds/{args[1]}/member"
    elif len(args) == 1 and args[0] in ROUTES:
        path = ROUTES[args[0]]
    else:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    result = _common.call("GET", path, cfg["connector"])
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
