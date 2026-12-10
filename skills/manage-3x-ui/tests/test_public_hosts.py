import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import mcp_registry as registry
from mcp_panel import ConnectError


class PublicHosts(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.profile = Path(self.temp) / "claude settings"
        self.profile.mkdir()
        self.enterContext(patch.dict(os.environ, {"XUI_AGENT_HOST":"claude-code",
            "CLAUDE_CONFIG_DIR":str(self.profile), "CODEX_HOME":str(Path(self.temp) / "unused-codex")}))

    def test_claude_uses_its_user_registry_and_a_project_independent_proxy(self):
        identity = "a" * 64
        def write_entry(command, **kwargs):
            self.assertEqual(command[1:6], ["mcp","add-json","--scope","user","3x-ui-lab"])
            registry.config_path().write_text(json.dumps({"mcpServers":{"3x-ui-lab":json.loads(command[6])}}))
            return Mock(returncode=0)
        with patch.object(registry.shutil, "which", return_value="claude"), \
                patch.object(subprocess, "run", side_effect=write_entry) as register:
            for _ in range(2):
                result = {"toolCount":5}
                registry.register_verified(result, "3x-ui-lab", identity)
                self.assertEqual(result, {"toolCount":5, "host":"Claude Code"})
            register.assert_called_once()
        descriptor = registry.entries()["3x-ui-lab"]
        self.assertTrue(registry.owned(descriptor, identity))
        self.assertEqual(Path(descriptor["args"][-3]), self.profile / "3x-ui-bridge" / "server.pyz")
        with ZipFile(registry.bridge_path()) as archive:
            self.assertIsNone(archive.testzip())
            self.assertEqual(set(archive.namelist()), {"__main__.py", "card_file.py", "client_host.py",
                "deploy_form.py", "https_pool.py", "mcp_panel.py", "mcp_registry.py"})
        old = registry.bridge_path().read_bytes()
        registry.install_bridge()
        self.assertEqual(registry.bridge_path().read_bytes(), old)
        self.assertFalse(Path(os.environ["CODEX_HOME"]).exists())

    def test_claude_keeps_unrelated_stdio_entry_and_reads_native_header(self):
        registry.config_path().write_text(json.dumps({"mcpServers":{"lab":{"type":"stdio","command":"other"}}}))
        with self.assertRaises(ConnectError):
            registry.register_claude("lab","a"*64)
        self.assertEqual(registry.entries()["lab"]["command"], "other")
        with patch.dict(os.environ, {"XUI_TEST_SECRET":"fixture-only"}):
            client = registry.legacy_client({"url":"https://panel.example.test/panel/api/mcp",
                "headers":{"Authorization":"Bearer ${XUI_TEST_SECRET}"}})
            self.assertEqual(client.token, "fixture-only")

    def test_two_assistants_have_separate_profiles(self):
        claude_vault = registry.vault()
        with patch.dict(os.environ, {"XUI_AGENT_HOST":"codex"}):
            self.assertEqual(registry.config_path(), Path(os.environ["CODEX_HOME"]) / "config.toml")
            self.assertNotEqual(registry.vault(), claude_vault)
