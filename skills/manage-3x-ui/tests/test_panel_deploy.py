import base64
import hashlib
import io
import json
import os
import socket
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import deploy_form as form
import deploy_remote as worker
import panel_deploy as deploy


def fields(**updates):
    return dict(dict(name="测试",ip="8.8.8.8",domain="",sshUser="root",sshPort=22,auth="password",keyPath="",
                     sshPassword="ssh-only-fixture",admin="user",password="demo-管理员-!$()",panelPort=8443,ufw=False),
                **updates)


class DeployTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state=Path(tmp.name)

    def new(self):
        path=Path(form.new_form(self.state,self.state)["visualPath"])
        return json.loads(path.read_text(encoding="utf-8").split("data-model>",1)[1].split("</script>",1)[0])

    @staticmethod
    def wire(model, data):
        key=AESGCM.generate_key(bit_length=256)
        pub=serialization.load_der_public_key(base64.b64decode(model["key"]))
        boxed=pub.encrypt(key,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
        iv=os.urandom(12)
        cipher=AESGCM(key).encrypt(iv,json.dumps(data).encode(),model["id"].encode())
        b64=lambda x:base64.urlsafe_b64encode(x).decode().rstrip("=")
        return "部署 3X-UI · "+model["id"]+"\nXUI1."+".".join(map(b64,(boxed,iv,cipher)))

    def test_encrypted_cross_card_or_tampered_submission_is_read_only(self):
        a,b=self.new(),self.new()
        wire=self.wire(a,fields())
        wrong=wire.replace(a["id"],b["id"])
        token,parts=form.split_wire(wire)
        self.assertEqual(form.open_form(self.state/token,token,parts),fields())
        with patch.object(deploy,"remote") as ssh:
            with self.assertRaises(ValueError):
                deploy.process(self.state,"submit",wrong,self.state)
            altered=wire[:-6]+("X" if wire[-6]!="X" else "Y")+wire[-5:]
            with self.assertRaises(ValueError):
                deploy.process(self.state,"submit",altered,self.state)
            ssh.assert_not_called()

    def test_completed_replay_and_credential_cleanup(self):
        model=self.new()
        d=fields()
        wire=self.wire(model,d)
        info={"kind":"created","port":8443,"running":True,"path":"/secret-path/","cert":"/tls/cert","key":"/tls/key"}
        with patch.object(deploy,"remote",return_value=info) as ssh, patch.object(deploy,"public_https",return_value={"public":True,"https":True}):
            first=deploy.process(self.state,"submit",wire,self.state)
            repeated=deploy.process(self.state,"submit",wire,self.state)
            third=deploy.process(self.state,"retry",model["id"],self.state)
            self.assertEqual(first,repeated)
            self.assertEqual(first,third)
            ssh.assert_called_once()
            with self.assertRaises(ValueError):
                deploy.process(self.state,"submit",self.wire(model,fields(ip="1.1.1.1")),self.state)
        folder=self.state/model["id"]
        self.assertEqual(set(form.read_private(folder/"request.bin")),{"hash"})
        self.assertFalse((folder/"key.bin").exists())
        reply=json.dumps(first)
        self.assertNotIn("secret-path",reply)
        self.assertNotIn(d["password"],reply)
        html=Path(first["receiptPath"]).read_text(encoding="utf-8")
        self.assertNotIn(d["sshPassword"],html)
        stored=form.read_private(folder/"result.bin")
        self.assertEqual(stored["password"],d["password"])
        self.assertEqual(stored["url"],"https://8.8.8.8:8443/secret-path/")

    def test_explicit_retry_preserves_generated_password_and_single_target(self):
        model=self.new(); wire=self.wire(model,fields(password=""))
        seen=[]
        def remote(d,token,pins):
            seen.append((d["ip"],token,d["password"]))
            if len(seen)==1:raise deploy.DeployError("ACME_PORT")
            return {"kind":"created","running":False}
        with patch.object(deploy,"remote",side_effect=remote):
            a=deploy.process(self.state,"submit",wire,self.state)
            self.assertEqual(a["code"],"ACME_PORT")
            self.assertEqual(a,deploy.process(self.state,"submit",wire,self.state))
            self.assertEqual(deploy.process(self.state,"retry",model["id"],self.state)["status"],"created")
        self.assertEqual(len(seen),2)
        self.assertEqual(seen[0],seen[1])
        self.assertTrue(seen[0][-1])

    def test_existing_does_not_return_unapplied_credentials(self):
        info={"kind":"existing","version":"v3.10.1","port":5555,"path":"/old/","running":True,"cert":"/etc/old/cert.pem"}
        with patch.object(deploy,"public_https",return_value={"public":False,"https":False}):
            res=deploy.make_receipt(fields(ip="2606:4700:4700::1111"),info)
        self.assertEqual(res["url"],"https://[2606:4700:4700::1111]:5555/old/")
        self.assertFalse(res["public"])
        self.assertNotIn("admin",res)
        self.assertNotIn("password",res)

    def test_domain_ip_and_ipv6_certificate_commands(self):
        for ip in ("1.1.1.1","2606:4700:4700::1111"):
            d=form.validate(fields(ip=ip))
            ip_args=worker.cert_args(d,"lineage")
            self.assertEqual(ip_args[-4:],["--required-profile","shortlived","--ip-address",ip])
            self.assertNotIn("-d",ip_args)
            d=form.validate(fields(ip=ip,domain=" PANEL.Example.Com. "))
            fqdn=worker.cert_args(d,"lineage")
            self.assertEqual(fqdn[-2:],["-d","panel.example.com"])
            self.assertNotIn("--ip-address",fqdn)

    def test_domain_failure_does_not_connect_or_fall_back_to_ip(self):
        with patch.object(socket,"getaddrinfo",return_value=[]),patch.object(deploy,"connect") as ssh:
            with self.assertRaisesRegex(deploy.DeployError,"DNS"):
                deploy.remote(fields(domain="panel.example.org"),"a"*32,self.state)
            ssh.assert_not_called()

    def test_invalid_target_ports_or_control_characters(self):
        for changes in ({"domain":"https://a.example/x"},{"domain":"1.1.1.1"},{"ip":"127.0.0.1"},
                        {"ip":"ff02::1"},{"ip":"fe80::1%eth0"},{"sshPort":True},{"panelPort":80},
                        {"panelPort":22},{"sshPort":80},{"sshUser":"root;id"},{"password":"a\nb"},
                        {"password":"界"*25}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                form.validate(fields(**changes))

    def test_scoped_errors_and_pending_review(self):
        m=deploy.make_receipt(fields(),{"kind":"failed","code":"untrusted remote output containing password"})
        self.assertEqual(m["code"],"REMOTE_IO")
        self.assertNotIn("untrusted",json.dumps(m))
        self.assertNotIn("url",m)

    def test_public_proof_rejects_another_valid_certificate_or_external_redirect(self):
        fingerprint=hashlib.sha256(b"test leaf").hexdigest()
        with patch.object(deploy.http.client,"HTTPSConnection") as https:
            conn=https.return_value
            conn.sock.getpeercert.return_value=b"test leaf"
            response=conn.getresponse.return_value
            response.status=302
            response.getheader.return_value="https://elsewhere.example/secret/"
            other=deploy.public_https("panel.example",8443,"/secret/",fingerprint)
            self.assertTrue(other["https"])
            self.assertFalse(other["public"])
            response.getheader.return_value="/secret/"
            self.assertFalse(deploy.public_https("panel.example",8443,"/secret/",fingerprint)["public"])
            response.getheader.return_value="/secret/login"
            conn.getresponse.side_effect=[response,Mock(status=200)]
            self.assertTrue(deploy.public_https("panel.example",8443,"/secret/",fingerprint)["public"])
            result=deploy.public_https("panel.example",8443,"/secret/","0"*64)
            self.assertFalse(result["public"])
            self.assertTrue(result["differentCert"])
            self.assertTrue(deploy.public_https("panel.example",8443,"/secret/")["missingLeaf"])

    def test_hash_and_traversal_protection(self):
        archive=self.state/"bad.tar.gz"
        with tarfile.open(archive,"w:gz") as f:
            m=tarfile.TarInfo("x-ui/../trick");m.size=3;f.addfile(m,io.BytesIO(b"bad"))
        with self.assertRaisesRegex(worker.Fault,"DIGEST"):
            worker.unpack(archive,self.state,"0"*64)
        with self.assertRaisesRegex(worker.Fault,"ARCHIVE"):
            worker.unpack(archive,self.state,hashlib.sha256(archive.read_bytes()).hexdigest())
        self.assertFalse((self.state/"trick").exists())


if __name__=="__main__":
    unittest.main()
