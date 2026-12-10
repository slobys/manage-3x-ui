import json
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch
from urllib.request import Request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import deploy_remote as remote
from https_pool import HTTPSPool
import mcp_onboard as onboard
import mcp_panel
import named_nodes


class FastOps(unittest.TestCase):
    def test_failed_receipt_render_keeps_all_three_links_for_the_originating_chat(self):
        delivery = {"receiptFallback": True, "uri": "vless://fixture", "subscriptions": {
            "sub": {"url": "https://example.invalid/sub"}, "clash": {"url": "https://example.invalid/clash"}}}
        worker = named_nodes.Worker()
        worker.paths = {}
        with tempfile.TemporaryDirectory() as tmp, patch.object(named_nodes, "run_action", return_value=delivery):
            worker.workspace = Path(tmp)
            result = worker.handle({"action": "local", "data": {"action": "deliver", "threadKey": "owner"}})
            replay = {"action": "receipt_text", "data": {"id": result["fallbackId"], "threadKey": "other"}}
            with self.assertRaisesRegex(named_nodes.ConnectError, "不属于当前聊天"):
                worker.handle(replay)
            replay["data"]["threadKey"] = "owner"
            self.assertEqual(worker.handle(replay)["links"], {"node": "vless://fixture",
                "sub": "https://example.invalid/sub", "clash": "https://example.invalid/clash"})

    def test_fresh_https_subscriptions_skip_conflicts_and_leave_other_settings(self):
        from contextlib import closing
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/"test.db"
            with closing(sqlite3.connect(db)) as con, con:
                con.execute("CREATE TABLE settings (id INTEGER PRIMARY KEY, key TEXT, value TEXT)")
                con.executemany("INSERT INTO settings(key,value) VALUES (?,?)",
                                [("subEnable","false"),("subClashPath","/existing/"),("other","retained")])
            listeners=Mock(stdout=b"LISTEN 0 10 *:2096 *:*\n")
            with patch.object(remote,"DB",db),patch.object(remote,"run",return_value=listeners):
                self.assertEqual(remote.configure_subscriptions(2097,"cert","key"),2098)
                self.assertEqual(remote.configure_subscriptions(2097,"cert","key"),2098)
                remote.write_settings({"mcpEnable":"true"})
                remote.write_settings({"mcpEnable":"true"})
                self.assertEqual(remote.settings()["mcpEnable"],"true")
            with closing(sqlite3.connect(db)) as con:
                rows=con.execute("SELECT key,value FROM settings").fetchall()
                self.assertEqual(len(rows),len(dict(rows)))
                self.assertEqual(dict(rows),{"subEnable":"true","subClashEnable":"true","subCertFile":"cert",
                    "subKeyFile":"key","subPort":"2098","subClashPath":"/existing/","other":"retained","mcpEnable":"true"})

    def test_named_lookup_skips_unrelated_credentials(self):
        with patch.object(onboard,"entries",return_value={"hk":{"url":"https://example.invalid/panel/api/mcp"}}), \
                patch.object(onboard,"connections",side_effect=AssertionError("global enumeration")), \
                patch.object(onboard,"read_private",side_effect=AssertionError("unrelated credential")):
            self.assertEqual(onboard.named_entry("hk")[1],("native",None))

    def test_private_download_overlaps_acme_and_publishes_only_on_success(self):
        for fail in (False, True):
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as temp:
                root=Path(temp)
                panel=root/"x-ui"
                marker=root/"checkpoint"
                download,acme=threading.Event(),threading.Event()
                record={}
                def stage(directory):
                    download.set()
                    self.assertTrue(acme.wait(2))
                    tree=directory/"x-ui"
                    tree.mkdir()
                    return tree
                def issue(_):
                    acme.set()
                    self.assertTrue(download.wait(2))
                    self.assertFalse(panel.exists())
                    if fail:
                        raise remote.Fault("ACME")
                    return "cert.pem","priv.pem"
                with patch.object(remote,"PANEL_DIR",panel),patch.object(remote,"stage_binary",side_effect=stage), \
                        patch.object(remote,"issue",side_effect=issue):
                    if fail:
                        with self.assertRaises(remote.Fault):remote.prepare_components({},record,marker)
                        self.assertFalse(panel.exists())
                        self.assertFalse(marker.exists())
                    else:
                        remote.prepare_components({},record,marker)
                        self.assertTrue(panel.is_dir())
                        self.assertEqual(set(record["timingsMs"]),{"certificate","package"})
                        self.assertEqual(json.loads(marker.read_text()),record)
                        with patch.object(remote,"issue",side_effect=AssertionError("duplicate issuance")):
                            remote.prepare_components({},record,marker)

    def test_https_pool_is_scoped_and_does_not_repost_an_ambiguous_write(self):
        client=mcp_panel.NativeMcp("https://example.invalid/","fixture-credential")
        client.keep_alive()
        conn=Mock()
        response=conn.getresponse.return_value
        response.status,response.will_close=200,False
        response.read.side_effect=[json.dumps({"jsonrpc":"2.0","id":n,"result":{}}).encode() for n in (40,41)]
        with patch.object(mcp_panel.http.client,"HTTPSConnection",return_value=conn) as create:
            self.assertEqual(client.request("tools/call",{"name":"get_server_status"},40),{})
            self.assertEqual(client.request("tools/call",{"name":"get_settings"},41),{})
            conn.getresponse.side_effect=ConnectionResetError()
            with self.assertRaises(mcp_panel.ConnectError):
                client.request("tools/call",{"name":"save_inbound"},42)
            self.assertEqual(create.call_count,1)
            self.assertEqual(conn.request.call_count,3)
        client.close()

    def test_web_pool_rechecks_peer_after_a_stale_read_and_never_retries_a_write(self):
        conn, retry = Mock(), Mock()
        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = b"{}"
        response.status, response.will_close = 200, False
        conn.getresponse.side_effect = [response, ConnectionResetError()]
        retry.getresponse.side_effect = [response, ConnectionResetError()]
        verify_peer = Mock()
        transport = HTTPSPool("example.invalid",443,Mock(),1,Mock(),verify_peer=verify_peer)
        read = Request("https://example.invalid/state?view=1")
        write = Request("https://example.invalid/state",data=b"{}")
        with patch("https_pool.HTTPSConnection",side_effect=[conn,retry]) as create:
            self.assertEqual(transport.read(read,64,retry_read=True)[2],b"{}")
            self.assertEqual(transport.read(read,64,retry_read=True)[2],b"{}")
            with self.assertRaises(ConnectionResetError):
                transport.read(write,64)
            with self.assertRaisesRegex(ValueError,"origin"):
                transport.read(Request("https://other.invalid/state"),64)
        self.assertEqual(create.call_count,2)
        self.assertEqual([call.args[0] for call in verify_peer.call_args_list],[conn.sock,retry.sock])
        self.assertEqual(retry.request.call_args.args[:2],("POST","/state"))
        self.assertEqual(retry.request.call_count,2)
        conn.close.assert_called_once()
        retry.close.assert_called_once()

if __name__=="__main__":
    unittest.main()
