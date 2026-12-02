import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "export_links.py"
ID = "00000000-0000-4000-8000-000000000001"
URI = f"vless://{ID}@hk.example.invalid:2053?type=ws&security=tls&path=%2Fa%252Fb&sni=tls.example.invalid&host=ws.example.invalid#Demo%20HK"
EXPECT = {"clientId": ID, "port": 2053, "endpoint": "hk.example.invalid", "sni": "tls.example.invalid",
          "host": "ws.example.invalid", "path": "/a%2Fb", "strictTls": True}


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "node.txt"

    def invoke(self, request, *options):
        result = subprocess.run([sys.executable, str(SCRIPT), "--output", str(self.out), *options],
                                input=json.dumps(request).encode(), capture_output=True)
        detail = result.stdout + result.stderr
        self.assertNotIn(ID.encode(), detail)
        self.assertNotIn(b"hk.example.invalid", detail)
        self.assertNotIn(b"TEST_SECRET", detail)
        return result

    def test_selected_link_matches_parameters_and_preserves_exact_bytes_on_retry(self):
        request = {"links": [URI, URI], "vlessWsTls": EXPECT}
        for expected_status in ["created", "unchanged"]:
            res = self.invoke(request)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(res.stdout), {"status": expected_status, "links": 1, "readback": True,
                                                      "wsTlsParametersChecked": True})
            self.assertEqual(self.out.read_bytes(), (URI + "\n").encode())

    def test_wrong_target_or_transport_is_rejected_before_writing(self):
        for bad in [URI.replace("type=ws", "type=invalid"), URI.replace("security=tls", "security=none"),
                    URI.replace(":2053?", ":443?"), URI.replace("ws.example", "other.example"),
                    URI.replace("%2Fa%252Fb", "%2Fother"), URI.replace("tls.example", "other.example"),
                    URI.replace(ID, "TEST_SECRET"), URI.replace("#", "&insecure=1#"),
                    URI.replace("type=ws", "type=ws&type=tcp")]:
            with self.subTest(case=bad.split("@")[-1].split("?")[0]):
                self.assertNotEqual(self.invoke({"links": [bad], "vlessWsTls": EXPECT}).returncode, 0)
                self.assertFalse(self.out.exists())

    def test_output_collision_preserves_previous_file_and_removes_temporary_file(self):
        self.out.write_bytes(b"existing unrelated file\n")
        self.assertNotEqual(self.invoke([URI]).returncode, 0)
        self.assertEqual(self.out.read_bytes(), b"existing unrelated file\n")
        self.assertEqual(list(self.out.parent.iterdir()), [self.out])

    def test_subscription_urls_malformed_nodes_and_control_characters_are_rejected(self):
        for bad in [["https://panel.example.invalid/sub/TEST_SECRET"], [URI + "\nTEST_SECRET"], [],
                    ["vless://TEST_SECRET@hk.example.invalid:bad"], {"links": [URI], "vlessWsTls": None}]:
            self.assertNotEqual(self.invoke(bad).returncode, 0)
            self.assertFalse(self.out.exists())

    def test_other_panel_uri_formats_pass_through_including_hysteria_multiport(self):
        rows = ["hy2://hk.example.invalid:2000-2010,443/?sni=tls.example.invalid#Sample",
                "ss://dGVzdA@ss.example.invalid:443#User", "vmess://eyJ2IjoiMiJ9"]
        res = self.invoke(rows)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse(json.loads(res.stdout)["wsTlsParametersChecked"])
        self.assertEqual(self.out.read_text(encoding="utf-8").splitlines(), rows)

    def test_compact_label_replaces_only_the_fragment_and_deduplicates_aliases(self):
        base = "hysteria2://TEST_SECRET@hk.example.invalid:54443?alpn=h3&sni=hk.example.invalid&obfs-password=A%23B%2BC"
        rows = [base + "#Long-Hysteria2-import-name", base + "#Alias%20with%20spaces", base]
        for status in ("created", "unchanged"):
            run = self.invoke(rows, "--compact", "261202", "hk")
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(json.loads(run.stdout)["status"], status)
            self.assertEqual(self.out.read_bytes(), (base + "#261202-HY2-HK\n").encode())

    def test_compact_name_works_with_validated_vless_and_alternative_uri_schemes(self):
        run = self.invoke({"links": [URI], "vlessWsTls": EXPECT}, "--compact", "2612021530", "US")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(json.loads(run.stdout)["wsTlsParametersChecked"])
        self.assertEqual(self.out.read_text(encoding="utf-8").strip(), URI.split("#")[0] + "#2612021530-VL-US")
        self.out.unlink()
        rows = ["ss://ZHVtbXk@ss.example.invalid:443#SS", "trojan://TEST_SECRET@t.example.invalid:443#Demo",
                "hy2://h.example.invalid:2000-2010,443/#Old", f"vmess://{ID}@v.example.invalid:443?type=ws#VM"]
        res = self.invoke(rows, "--compact", "261202153025", "JP")
        self.assertEqual(res.returncode, 0, res.stderr)
        expected = [v.split("#")[0] + "#261202153025-" + code + "-JP" for v, code in zip(rows, ["SS", "TJ", "HY2", "VM"])]
        self.assertEqual(self.out.read_text(encoding="utf-8").splitlines(), expected)

    def test_vmess_base64_changes_only_the_client_display_field(self):
        original = {"v": "2", "ps": "旧名", "id": ID, "add": "vm.example.invalid", "port": "443",
                    "path": "/a%2Fb", "net": "ws", "tls": "tls", "extra": {"text": "原始数据"}}
        raw = base64.urlsafe_b64encode(json.dumps(original, ensure_ascii=False).encode()).decode().rstrip("=")
        res = self.invoke(["vmess://" + raw], "--compact", "261202", "HK")
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = self.out.read_text(encoding="utf-8").strip().removeprefix("vmess://")
        self.assertEqual(json.loads(base64.urlsafe_b64decode(payload)), {**original, "ps": "261202-VM-HK"})

    def test_invalid_date_region_ambiguous_name_and_bad_vmess_publish_nothing(self):
        for timestamp, region in (("261332", "HK"), ("261202", "HKG"), ("20261202", "HK")):
            self.assertNotEqual(self.invoke([URI], "--compact", timestamp, region).returncode, 0)
        self.assertNotEqual(self.invoke([URI, URI.replace(":2053?", ":5443?")], "--compact", "261202", "HK").returncode, 0)
        self.assertNotEqual(self.invoke(["vmess://TEST_SECRET!"], "--compact", "261202", "HK").returncode, 0)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
