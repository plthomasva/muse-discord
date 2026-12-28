#!/usr/bin/env python3
# Copyright (c) 2026 Peter Thomas
# SPDX-License-Identifier: MIT
"""Shared plumbing for the contrib vault adapters (vault_privileged.py,
oauth_reader.py): role-config resolution, the vault-surrogate request
path, and the outbound safeguards.

These adapters are main-agent tools, run on ask as their own process.
They are never imported by monitor.py: the resident monitor holds an
exposed token, these hold none at all (the credential stays in the
Muse vault and requests carry a host-locked surrogate), and no
process may touch both kinds of credential. See ../TOPOLOGY.md.

Each adapter also runs standalone, copied out of this repo with no
config file: the connector name and channel allowlist then come from
flags/environment, and the safeguards below fall back to built-in
equivalents when the repo's muse_roles.py / secret_scan.py are not
importable.
"""
import json
import os
import re
import sys
import urllib.request

_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO = os.path.dirname(_HERE)
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

try:
    import muse_roles as _roles
except ImportError:  # standalone copy: defaults only, role still checked
    _roles = None

try:
    import secret_scan as _scan
except ImportError:
    _scan = None

BASE = "https://discord.com/api/v10"

# Fallback secret-shape scan (when secret_scan.py is not importable):
# refuse to post anything that looks like a Discord bot/user token
# (three base64url segments) or an MFA token, so a credential pasted
# into message text can never leave through post.
TOKEN_SHAPE = re.compile(r"[\w-]{24,}\.[\w-]{6,}\.[\w-]{27,}|mfa\.[\w-]{84,}")


class Refused(SystemExit):
    """An outbound safeguard or role check refused the operation."""


def check_outbound(text):
    """Refuse text carrying something shaped like a Discord token.
    The repo's secret_scan (snowflake-checked token shapes, disguised
    forms) when importable, plus the MFA-token shape it does not
    cover; standalone, the shape regex alone."""
    if _scan is not None:
        found = _scan.find(text)
        if found:
            raise Refused(f"refused: message contains {found}")
    if TOKEN_SHAPE.search(text):
        raise Refused("refused: message contains a token-shaped string")


def post_body(text):
    """The create-message body: content plus the allowed_mentions
    lockdown ({"parse": []} makes @everyone/@here/role pings
    impossible at the API layer)."""
    check_outbound(text)
    return {"content": text, "allowed_mentions": {"parse": []}}


def check_channel(channel_id, allowed_channels):
    """Enforce the configured post allowlist. An empty allowlist means
    no restriction was configured; a non-empty one is a hard gate."""
    if allowed_channels and str(channel_id) not in allowed_channels:
        raise Refused(f"refused: channel {channel_id} is not in "
                      "allowed_channels")


def _load_config_file(path):
    try:
        import yaml
    except ImportError:
        raise Refused("refused: --config needs PyYAML "
                      "(pip install -r requirements.txt), or use "
                      "--connector / --allowed-channels flags instead")
    with open(path) as f:
        data = yaml.safe_load(f)
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise Refused(f"refused: {path} is not a settings file")
    return data


def resolve(expected_role, config_path=None, connector=None,
            allowed_channels=None):
    """This adapter instance's config: {role, custody, wake,
    connector, allowed_channels}.

    Sources, most specific first: explicit arguments (flags), then
    the config file's role declaration (validated exactly as the
    settings loader validates it), then the role's defaults. A config
    file declaring a different role is refused: an adapter must never
    run as another instance.
    """
    data = _load_config_file(config_path) if config_path else {}
    if _roles is not None:
        errors, resolved = _roles.validate(data)
        if errors:
            raise Refused("refused: invalid role config: "
                          + "; ".join(f"{k}: {m}" for k, m in errors))
    else:
        role = data.get("role", expected_role)
        resolved = {"role": role, "custody": None, "wake": None,
                    "connector": data.get("connector"),
                    "allowed_channels":
                        [str(c) for c in data.get("allowed_channels")
                         or []]}
    if data and resolved["role"] != expected_role:
        raise Refused(f"refused: config declares role "
                      f"{resolved['role']!r}; this adapter is the "
                      f"{expected_role!r} instance (see TOPOLOGY.md)")
    resolved["role"] = expected_role
    if connector:
        resolved["connector"] = connector
    if not resolved.get("connector"):
        resolved["connector"] = (_roles.default_connector(expected_role)
                                 if _roles else None)
    if allowed_channels is not None:
        resolved["allowed_channels"] = [str(c) for c in allowed_channels]
    return resolved


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("redirect refused, verify the endpoint")


def _surrogate():
    """(add_surrogate_to_request, read_json_response) from Muse's
    custom-connector credential helper. Imported lazily: --help and
    the safeguards work without it, and only a real request needs
    the vault."""
    folder = os.environ.get(
        "MUSE_DYNAMIC_CREDENTIALS_DIR",
        "/opt/muse/skills/custom-connector-setup/bin")
    if folder not in sys.path:
        sys.path.insert(0, folder)
    from dynamic_credentials import (add_surrogate_to_request,
                                     read_json_response)
    return add_surrogate_to_request, read_json_response


def call(method, path, connector, body=None):
    """One Discord REST call carrying the vault surrogate for
    `connector`, host-locked to discord.com. The raw credential is
    never in this process."""
    add_surrogate, read_json = _surrogate()
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(
        BASE + path,
        data=data,
        method=method,
        headers={
            "User-Agent": "DiscordBot (https://muse.ai, 1.0)",
            "Content-Type": "application/json",
        },
    )
    add_surrogate(request, connector, allowed_hosts=["discord.com"])
    with urllib.request.build_opener(_NoRedirect()).open(
            request, timeout=30) as response:
        return read_json(response)


def split_flags(argv, value_flags):
    """(flags dict, positional args): pull `--name value` /
    `--name=value` pairs for value_flags out of argv, wherever they
    appear, leaving the command and its arguments in order."""
    flags, rest = {}, []
    i = 0
    while i < len(argv):
        arg = argv[i]
        name, eq, value = arg.partition("=")
        if name in value_flags:
            if not eq:
                i += 1
                if i >= len(argv):
                    raise Refused(f"refused: {name} needs a value")
                value = argv[i]
            flags[name[2:].replace("-", "_")] = value
        else:
            rest.append(arg)
        i += 1
    return flags, rest
