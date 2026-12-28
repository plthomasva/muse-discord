# Copyright (c) 2026 Peter Thomas
# SPDX-License-Identifier: MIT
"""Per-instance roles (muse_roles.py) and the contrib vault adapters,
offline: the default is the pre-roles resident companion, custody and
wake derive from the role, invalid combinations are refused at load,
the monitor refuses a non-resident config, and the adapters' outbound
safeguards (token-shape refusal, allowed_mentions lockdown, channel
allowlist, role-mismatched config) hold with the transport stubbed.
MUT_DIR = the package tree under test."""
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "_lib"))
from common import MUT_DIR as MUT, scratch  # noqa: E402

sys.path.insert(0, MUT)
sys.path.insert(0, os.path.join(MUT, "contrib"))
import muse_roles as ROLES  # noqa: E402
import muse_settings as MS  # noqa: E402
import _common  # noqa: E402
import oauth_reader  # noqa: E402
import vault_privileged  # noqa: E402

PLUGINS = os.path.join(MUT, "plugins")
# A token-shaped string whose first segment decodes to a snowflake.
TOKEN_SHAPED = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA.Gabcde." + "A" * 30
MFA_SHAPED = "mfa." + "A" * 84


def load_text(text):
    d = scratch("role-cfg-")
    cfg = os.path.join(d, "config.yaml")
    with open(cfg, "w") as f:
        f.write(text)
    return MS.load(cfg, PLUGINS), cfg


def error_of(text):
    try:
        load_text(text)
    except MS.SettingsError as e:
        return str(e)
    raise AssertionError("expected a SettingsError")


class RoleConfig(unittest.TestCase):
    def test_default_is_resident_companion(self):
        st, _ = load_text('version: 1\nowners: ["123"]\n')
        self.assertEqual(st.role, "resident-companion")
        self.assertEqual(st.custody, "local-file")
        self.assertEqual(st.wake, "gateway")
        self.assertIsNone(st.connector)
        self.assertEqual(st.allowed_channels, [])

    def test_each_role_derives_custody_and_wake(self):
        cases = {
            "resident-companion": ("local-file", "gateway", None),
            "vault-privileged": ("vault-surrogate", "on-ask",
                                 "custom.discord-bot"),
            "oauth-reader": ("oauth-surrogate", "on-ask",
                             "custom.discord"),
        }
        for role, (custody, wake, connector) in cases.items():
            with self.subTest(role=role):
                st, _ = load_text(f"role: {role}\n")
                self.assertEqual((st.role, st.custody, st.wake,
                                  st.connector),
                                 (role, custody, wake, connector))
                self.assertEqual(ROLES.derived(role), (custody, wake))

    def test_stated_derived_values_are_accepted(self):
        st, _ = load_text("role: vault-privileged\n"
                          "custody: vault-surrogate\nwake: on-ask\n")
        self.assertEqual(st.role, "vault-privileged")

    def test_connector_and_allowlist_from_config(self):
        st, _ = load_text("role: vault-privileged\n"
                          "connector: custom.example\n"
                          'allowed_channels: ["123", "456"]\n')
        self.assertEqual(st.connector, "custom.example")
        self.assertEqual(st.allowed_channels, ["123", "456"])

    def test_invalid_combinations_rejected(self):
        bad = [
            "role: nope\n",
            "role: vault-privileged\nwake: gateway\n",
            "role: vault-privileged\ncustody: local-file\n",
            "role: oauth-reader\nwake: gateway\n",
            "custody: vault-surrogate\n",      # resident by default
            "wake: on-ask\n",
            "custody: nowhere\n",
            "wake: sometimes\n",
            # Cross-boundary keys in one file.
            "role: vault-privileged\ntoken_from: ~/bot_token\n",
            "role: oauth-reader\ntoken_from: env:TOKEN\n",
            "connector: custom.discord-bot\n",  # resident + vault name
            "role: resident-companion\nconnector: custom.x\n",
            'role: oauth-reader\nallowed_channels: ["123"]\n',
            'allowed_channels: ["123"]\n',
            "role: vault-privileged\nengine:\n  coalesce_seconds: 1\n",
            "role: vault-privileged\nallowed_channels: [alice]\n",
            "role: vault-privileged\nallowed_channels: \"123\"\n",
            "role: vault-privileged\nconnector: \"not a name!\"\n",
        ]
        for text in bad:
            with self.subTest(text=text):
                error_of(text)

    def test_error_names_the_derived_value(self):
        err = error_of("role: vault-privileged\nwake: gateway\n")
        self.assertIn("on-ask", err)

    def test_role_key_in_old_layout_is_mixed_layout(self):
        err = error_of("bot:\n  token_file: ~/t\nrole: vault-privileged\n")
        self.assertIn("mixes", err)


class SettingsShimWithoutSibling(unittest.TestCase):
    """watchdog.sh copies muse_settings.py alone; role validation
    must still work there (the built-in fallback)."""

    def test_shim_copy_validates_roles(self):
        import shutil
        d = scratch("role-shim-")
        shutil.copy(os.path.join(MUT, "muse_settings.py"), d)
        code = (
            "import muse_settings as MS\n"
            "open('c.yaml','w').write('owners: [\"123\"]\\n')\n"
            "st = MS.load('c.yaml', 'plugins')\n"
            "assert (st.role, st.custody, st.wake) == "
            "('resident-companion', 'local-file', 'gateway'), st.role\n"
            "open('c.yaml','w').write("
            "'role: vault-privileged\\nwake: gateway\\n')\n"
            "try:\n"
            "    MS.load('c.yaml', 'plugins')\n"
            "    raise SystemExit('mismatch accepted')\n"
            "except MS.SettingsError as e:\n"
            "    assert 'on-ask' in str(e), e\n"
            "print('shim ok')\n")
        env = dict(os.environ, PYTHONPATH=d, PYTHONDONTWRITEBYTECODE="1")
        r = subprocess.run([sys.executable, "-c", code],
                           capture_output=True, text=True, timeout=60,
                           env=env, cwd=d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("shim ok", r.stdout)


class MonitorRefusesOtherRoles(unittest.TestCase):
    def test_monitor_exits_on_vault_config(self):
        _, cfg = load_text("role: vault-privileged\n")
        env = dict(os.environ, MUSE_DISCORD_CONFIG=cfg,
                   PYTHONDONTWRITEBYTECODE="1")
        r = subprocess.run(
            [sys.executable, os.path.join(MUT, "monitor.py")],
            capture_output=True, text=True, timeout=60, env=env,
            cwd=scratch("role-monitor-"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("resident-companion", r.stderr)

    def test_monitor_never_imports_the_vault_adapters(self):
        with open(os.path.join(MUT, "monitor.py")) as f:
            src = f.read()
        for name in ("dynamic_credentials", "vault_privileged",
                     "oauth_reader", "add_surrogate"):
            self.assertNotIn(name, src)


class AdapterSafeguards(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self._real_call = _common.call
        _common.call = lambda m, p, c, body=None: \
            self.calls.append((m, p, c, body)) or {"ok": True}
        for var in ("MUSE_DISCORD_VAULT_CONFIG",
                    "MUSE_DISCORD_OAUTH_CONFIG"):
            os.environ.pop(var, None)

    def tearDown(self):
        _common.call = self._real_call

    def test_post_locks_down_allowed_mentions(self):
        self.assertEqual(
            vault_privileged.main(["post", "123", "hi @everyone"]),
            0)
        _, _, connector, body = self.calls[-1]
        self.assertEqual(connector, "custom.discord-bot")
        self.assertEqual(body["allowed_mentions"], {"parse": []})

    def test_token_shaped_text_refused(self):
        for text in (TOKEN_SHAPED, MFA_SHAPED,
                     f"look: {TOKEN_SHAPED}"):
            with self.subTest(text=text[:20]):
                self.assertEqual(
                    vault_privileged.main(["post", "123", text]), 2)
        self.assertEqual(self.calls, [])

    def test_channel_allowlist_from_flag_and_config(self):
        self.assertEqual(vault_privileged.main(
            ["--allowed-channels", "999", "post", "123", "hi"]), 2)
        self.assertEqual(self.calls, [])
        _, cfg = load_text("role: vault-privileged\n"
                           "connector: custom.example\n"
                           'allowed_channels: ["123"]\n')
        self.assertEqual(vault_privileged.main(
            ["--config", cfg, "post", "456", "hi"]), 2)
        self.assertEqual(vault_privileged.main(
            ["--config", cfg, "post", "123", "hi"]), 0)
        self.assertEqual(self.calls[-1][2], "custom.example")

    def test_adapter_refuses_another_roles_config(self):
        _, cfg = load_text("role: oauth-reader\n")
        self.assertEqual(
            vault_privileged.main(["--config", cfg, "me"]), 2)
        _, cfg = load_text("role: vault-privileged\n")
        self.assertEqual(oauth_reader.main(["--config", cfg, "me"]), 2)
        self.assertEqual(self.calls, [])

    def test_oauth_reader_is_read_only(self):
        self.assertEqual(oauth_reader.main(["me"]), 0)
        self.assertEqual(self.calls[-1][:3],
                         ("GET", "/users/@me", "custom.discord"))
        self.assertEqual(oauth_reader.main(["member", "555"]), 0)
        self.assertEqual(self.calls[-1][1],
                         "/users/@me/guilds/555/member")
        self.assertEqual(oauth_reader.main(["post", "123", "hi"]), 2)


if __name__ == "__main__":
    unittest.main()
