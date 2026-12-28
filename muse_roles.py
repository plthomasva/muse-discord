#!/usr/bin/env python3
# Copyright (c) 2026 Peter Thomas
# SPDX-License-Identifier: MIT
"""muse_roles.py -- per-instance roles: what kind of Discord instance
this config describes, and the credential custody and wake mechanism
that follow from it.

One codebase, three roles, always as separate processes/instances
sharing a protocol -- never one process that touches both an exposed
token and a vault surrogate (see TOPOLOGY.md):

  resident-companion  The monitor (monitor.py). A deterministic,
                      non-LLM process holds the bot token in a local
                      file (mode 600) or an environment variable,
                      keeps a gateway connection, and wakes a worker
                      through the queue/hook protocol. This is the
                      default, and what every install that predates
                      roles already is: a config with no `role:` key
                      behaves exactly as it always has.
  vault-privileged    A mailbox bot (contrib/vault_privileged.py). Its
                      token never leaves the Muse credential vault;
                      requests carry a host-locked surrogate instead.
                      A vaulted token cannot hold a gateway
                      connection (the gateway IDENTIFY payload carries
                      the raw token, and there is no HTTP request for
                      a surrogate to be swapped into), so this role is
                      woken on ask: the main agent reads history and
                      posts directly, with a human in the loop.
  oauth-reader        A read-only OAuth identity reader
                      (contrib/oauth_reader.py): the owner's own
                      profile, servers, member info and linked
                      accounts, through a vaulted OAuth token. On ask,
                      like vault-privileged, and it cannot post.

Custody and wake are DERIVED from the role, not independently
toggleable, because most combinations are invalid: vault custody with
a gateway wake is impossible, and a local-file token with an on-ask
wake wastes the resident. A config may state `custody:` / `wake:`
explicitly (documentation in place), but only with the derived value;
anything else is rejected at load, with the derived value named.

The same validation rejects the other cross-boundary combinations:
a `token_from:` local token source in a vaulted instance, a vault
`connector:` name in the resident instance, an `allowed_channels:`
post allowlist outside vault-privileged, and monitor `engine:`
settings outside resident-companion. The monitor itself refuses to
start on a non-resident config, and each contrib adapter refuses a
config whose role is not its own -- so no process ever holds both
kinds of credential, even by misconfiguration.
"""
import re

DEFAULT_ROLE = "resident-companion"

# role -> derived custody, derived wake, default vault connector name
# (None for the resident, which holds its token locally instead).
ROLES = {
    "resident-companion": {
        "custody": "local-file",
        "wake": "gateway",
        "connector": None,
    },
    "vault-privileged": {
        "custody": "vault-surrogate",
        "wake": "on-ask",
        "connector": "custom.discord-bot",
    },
    "oauth-reader": {
        "custody": "oauth-surrogate",
        "wake": "on-ask",
        "connector": "custom.discord",
    },
}

CUSTODIES = tuple(sorted({r["custody"] for r in ROLES.values()}))
WAKES = tuple(sorted({r["wake"] for r in ROLES.values()}))

# Top-level config keys that belong to the role declaration.
ROLE_KEYS = ("role", "custody", "wake", "connector", "allowed_channels")

_ID_RE = re.compile(r"^[0-9]{1,25}$")
# A connector name is an identifier, never a credential: keep it to the
# shape Muse connector names actually have.
_CONNECTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$")


def derived(role):
    """(custody, wake) for a role, or None for an unknown role."""
    spec = ROLES.get(role)
    if spec is None:
        return None
    return spec["custody"], spec["wake"]


def default_connector(role):
    """The vault connector name a role uses unless `connector:` says
    otherwise (None for resident-companion)."""
    spec = ROLES.get(role)
    return spec["connector"] if spec else None


def validate(data):
    """Validate the role declaration in a parsed config dict.

    Returns (errors, resolved): errors is a list of (key, message)
    pairs in the settings parser's style; resolved is a dict with
    role, custody, wake, connector and allowed_channels, fully
    defaulted (meaningful only when errors is empty). A config with
    no role keys at all resolves to resident-companion with its
    derived custody and wake -- the pre-roles behaviour, unchanged.
    """
    errors = []
    role = data.get("role", DEFAULT_ROLE)
    if not isinstance(role, str) or role not in ROLES:
        errors.append(("role", f"{role!r} is not a role; valid: "
                               + ", ".join(ROLES)))
        # Keep checking the rest against the default so one bad file
        # reports all of its problems at once.
        role = DEFAULT_ROLE
    custody, wake = derived(role)

    for key, want, valid in (("custody", custody, CUSTODIES),
                             ("wake", wake, WAKES)):
        stated = data.get(key)
        if stated is None:
            continue
        if stated not in valid:
            errors.append((key, f"{stated!r} is not valid; valid: "
                                + ", ".join(valid)))
        elif stated != want:
            errors.append((key, f"{stated!r} does not go with role "
                                f"{role!r}: {key} is derived from the "
                                f"role and is {want!r} (see TOPOLOGY.md)"))

    connector = data.get("connector")
    if connector is not None:
        if role == DEFAULT_ROLE:
            errors.append(("connector",
                           "a vault connector name does not belong in a "
                           "resident-companion config: the monitor holds "
                           "its token locally (token_from:) and must "
                           "never touch a vault surrogate; put the "
                           "connector in the vault-privileged or "
                           "oauth-reader instance's own config"))
        elif not isinstance(connector, str) \
                or not _CONNECTOR_RE.match(connector.strip()):
            errors.append(("connector",
                           "expected a connector name like "
                           f"{default_connector(role)!r} (never a token)"))
        else:
            connector = connector.strip()
    if connector is None or role == DEFAULT_ROLE:
        connector = default_connector(role)

    allowed = data.get("allowed_channels")
    if allowed is not None:
        if role != "vault-privileged":
            errors.append(("allowed_channels",
                           "a post allowlist only applies to the "
                           "vault-privileged role"))
            allowed = None
        elif not isinstance(allowed, list):
            errors.append(("allowed_channels",
                           "expected a list of channel ids, like "
                           '["123456789012345678"]'))
            allowed = None
        else:
            for c in allowed:
                if not _ID_RE.match(str(c)):
                    errors.append(("allowed_channels",
                                   f"{c!r}: expected a Discord channel "
                                   "id (digits)"))
            allowed = [str(c) for c in allowed]

    if role != DEFAULT_ROLE:
        if data.get("token_from") is not None:
            errors.append(("token_from",
                           f"a local token source does not belong in a "
                           f"{role} config: its credential stays in the "
                           "vault and is reached through the connector "
                           "surrogate, never a local file"))
        if data.get("engine") is not None:
            errors.append(("engine",
                           "engine settings belong to the "
                           "resident-companion monitor; a "
                           f"{role} instance has no monitor"))

    resolved = {
        "role": role,
        "custody": custody,
        "wake": wake,
        "connector": connector,
        "allowed_channels": allowed or [],
    }
    return errors, resolved
