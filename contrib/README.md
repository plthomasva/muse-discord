<!-- Copyright (c) 2026 Peter Thomas. SPDX-License-Identifier: MIT -->
# contrib: the vaulted roles

Adapters for the two roles that do not run a monitor. Both are
main-agent tools, run on ask as their own process; neither is ever
imported by `monitor.py`. See [../TOPOLOGY.md](../TOPOLOGY.md) for
the deployment model and the separate-process rule.

| file | role | what it does |
|---|---|---|
| `vault_privileged.py` | `vault-privileged` | The mailbox bot: identity, guilds, channels, history, post, open DM — through a vault surrogate, token never local. |
| `oauth_reader.py` | `oauth-reader` | Read-only OAuth identity: profile, guilds, connections, member info. GET only, by construction. |
| `_common.py` | — | Shared plumbing: role-config resolution, the surrogate request path, outbound safeguards. |

## Running

Each adapter runs standalone with no config file (defaults: connector
`custom.discord-bot` / `custom.discord`, no channel restriction):

```bash
python3 contrib/vault_privileged.py me
python3 contrib/vault_privileged.py post <channel_id> "hello"
python3 contrib/oauth_reader.py me
```

Or point it at its instance config — a settings file whose role
declaration must match the adapter, so an adapter can never run as
another instance:

```bash
python3 contrib/vault_privileged.py --config vault.yaml post <channel_id> "hello"
```

```yaml
# vault.yaml
role: vault-privileged
connector: custom.discord-bot        # vault connector name
allowed_channels: ["345678901234567890"]  # post may target only these
```

`--connector NAME` and `--allowed-channels id,id` override the file;
`$MUSE_DISCORD_VAULT_CONFIG` / `$MUSE_DISCORD_OAUTH_CONFIG` name the
file when `--config` is omitted. The credential itself is reached
through Muse's custom-connector vault surrogate, host-locked to
discord.com; the raw token is never in the adapter process. (The
surrogate helper is found at
`/opt/muse/skills/custom-connector-setup/bin`, overridable with
`$MUSE_DYNAMIC_CREDENTIALS_DIR`.)

## Safeguards

On every `post`, always on:

- a secret-shape scan refuses token-shaped text (the repo's
  `secret_scan.py` when importable, plus an MFA-token shape);
- `allowed_mentions` is locked to `{"parse": []}` — @everyone, @here
  and role pings are impossible at the API layer;
- a configured `allowed_channels` list is a hard gate. If the bot is
  not an administrator, or a wrong-target post would hurt, set it.
