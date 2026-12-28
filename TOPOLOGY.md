<!-- Copyright (c) 2026 Peter Thomas. SPDX-License-Identifier: MIT -->
# Least-privilege two-bot deployment

One codebase, two deployment shapes — and, if you want both, two bots
that compose. Pick based on whether you want a mailbox with
vault-grade credential hygiene or a resident with a doorbell. Running
both, as separate bots in separate processes, is the least-privilege
deployment: each credential is exposed exactly as much as its job
requires, and no more.

## The roles

Every instance declares a role in its config (`role:`). Credential
custody and wake mechanism are **derived** from the role, not
independently toggleable, because most combinations are invalid: a
vaulted token cannot hold a gateway connection (the gateway IDENTIFY
payload carries the raw token, and there is no HTTP request for a
vault surrogate to be swapped into), and a local-file token with an
on-ask wake wastes the resident. A config may state `custody:` /
`wake:` explicitly, but only with the derived value; anything else is
rejected at load.

| role | custody (derived) | wake (derived) | who acts | runs as |
|---|---|---|---|---|
| `resident-companion` | `local-file` | `gateway` | a worker session with a persona file, policy-gated | `monitor.py` (the default) |
| `vault-privileged` | `vault-surrogate` | `on-ask` | the main agent, full memory, human in the loop | `contrib/vault_privileged.py` |
| `oauth-reader` | `oauth-surrogate` | `on-ask` | the main agent, read-only | `contrib/oauth_reader.py` |

A config with no `role:` key is `resident-companion` — exactly what
every install that predates roles already is. Nothing changes for
existing installs.

### resident-companion: the doorbell

The monitor is a deterministic, non-LLM process. It alone holds the
bot token (a mode-600 file, or an environment variable: `token_from:`),
keeps the gateway connection, enforces the settings policy —
allowlists, nonces, caps, secret scanning — and wakes a worker through
the queue/hook protocol only when there is work. The worker never
holds the token. This is the bot strangers can talk to, so this is
where the hard machinery lives. Its token is necessarily *exposed*:
some deterministic process on the machine can read it. Keep this bot's
Discord permissions as small as its job allows.

### vault-privileged: the mailbox

A second bot whose token never leaves the Muse credential vault.
Requests carry a host-locked surrogate (`connector:`, default
`custom.discord-bot`); the raw token is never in any process you run.
The price is the doorbell: no gateway, no autonomous replies. The
main agent reads history and posts on ask, with its full memory and
judgment and a human in the loop — which is also why this role needs
no policy engine. Outbound safeguards still apply on every post: a
secret-shape scan refuses token-shaped text, `allowed_mentions` is
locked to `{"parse": []}`, and `allowed_channels:` can pin posting to
named channels. Give this bot the wider Discord permissions (it is
the one that can be an administrator in a sandbox server), because
its credential hygiene is the strong one.

### oauth-reader: who is my owner

A read-only OAuth identity connector (`connector:`, default
`custom.discord`): the owner's profile, servers, member info and
linked accounts, through a vaulted OAuth token. It cannot post —
every route is a GET. It answers identity questions neither bot can.

## The separate-process rule

Modes are separate processes/instances sharing a protocol, **never
one process with a mode switch that touches both tokens**. A shared
codebase is fine; a shared process would dissolve the very boundary
the two-bot model exists to create. Concretely:

- `monitor.py` never imports the vault adapters, and refuses to start
  on a config whose role is not `resident-companion`.
- Each contrib adapter refuses a config declaring a different role.
- Validation rejects the cross-boundary combinations in one file: a
  `token_from:` local token source in a vaulted instance, a vault
  `connector:` in the resident instance, an `allowed_channels:` post
  allowlist outside `vault-privileged`, monitor `engine:` settings
  outside `resident-companion`, and any `custody:` / `wake:` that
  disagrees with the role's derived value.
- Persona, config and state are per instance, local only. Each
  instance has its own config file declaring its own role:

```yaml
# companion instance (monitor.py) — role may be omitted entirely
role: resident-companion
owners: ["123456789012345678"]
token_from: ~/.config/muse-discord/bot_token
engine:
  companion_bot_ids: ["234567890123456789"]  # the privileged bot
```

```yaml
# privileged instance (contrib/vault_privileged.py --config this-file)
role: vault-privileged
connector: custom.discord-bot
allowed_channels: ["345678901234567890"]
```

```yaml
# identity instance (contrib/oauth_reader.py --config this-file)
role: oauth-reader
connector: custom.discord
```

## How the two bots converse

List the privileged bot's user id in the companion's
`engine.companion_bot_ids`. Addressing a companion bot alone — a reply
to it, or an @mention of it alone — then does not close the resident
bot's conversational follow-up window; within the window it counts as
addressing the resident bot. Outside an open window it summons
nothing, and the window length is unchanged. So a person can talk to
the privileged bot (posted by the main agent) and the resident bot in
one thread without each message to one resetting the other's
conversation.

The reverse direction needs no machinery: the main agent reads the
thread through the vault adapter when asked.

## Which shape do you want?

- **Just the resident** (the default): one bot, a doorbell, autonomous
  replies under policy. Start with [SETUP.md](SETUP.md).
- **Just the mailbox**: one vaulted bot, no exposed token anywhere,
  no autonomous replies; your Muse reads and posts when you ask.
  See [contrib/README.md](contrib/README.md).
- **Both**: the resident as the public-facing companion with minimal
  permissions, the vaulted bot as the privileged mailbox, and
  optionally the OAuth reader for identity. Least privilege, both
  wake models, one codebase.
