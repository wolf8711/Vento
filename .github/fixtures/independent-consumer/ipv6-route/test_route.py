import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
spec=importlib.util.spec_from_file_location("verify_route",Path(__file__).with_name("verify-route.py"))
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)

class OracleTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.d=Path(self.tmp.name)
        (self.d/"package-uid.txt").write_text("package:com.vento.fixture.consumer uid:10123\n")
        (self.d/"shell-uid.txt").write_text("2000\n")
        plan={};self.events=[]
        count=0
        for f,host in mod.HOSTS.items():
            nonces={};rows={"uid":"10123","pid":"123"}
            for kind in mod.KINDS:
                count+=1;nonce=f"{count:032x}";nonces[kind]=nonce
                vals={"uid":"10123","status":"OK","origin":"DIRECT","nonce":nonce,"type":kind,"host":host,"localAddress":"10.0.2.15" if f==4 else "fec0::123","localPort":"10000"}
                rows.update({kind+"_"+k:v for k,v in vals.items()})
                self.events.extend([dict(event="tcp-accept" if kind=="TCP" else "datagram",type=kind,family=f,leaf="DIRECT"),dict(event="nonce",type=kind,family=f,leaf="DIRECT",nonce=nonce)])
            plan[str(f)]=nonces
            (self.d/f"batch-{f}.txt").write_text("".join(f"INSTRUMENTATION_RESULT: {k}={v}\n" for k,v in rows.items())+"INSTRUMENTATION_CODE: -1\n")
        (self.d/"plan.json").write_text(json.dumps(plan))
        self.save()
    def save(self):
        (self.d/"events.jsonl").write_text("".join(json.dumps(r)+"\n" for r in self.events))
    def tearDown(self):self.tmp.cleanup()
    def test_exact(self):self.assertIn("PASS",mod.verify(self.d))
    def test_ipv4_fallback_rejected(self):
        p=self.d/"batch-6.txt";p.write_text(p.read_text().replace("fec0::123","10.0.2.15"))
        with self.assertRaises(AssertionError):mod.verify(self.d)
    def test_wrong_host_family_rejected(self):
        self.events[-1]["family"]=4;self.save()
        with self.assertRaises(AssertionError):mod.verify(self.d)
    def test_missing_ipv6_host_record_rejected(self):
        self.events.pop();self.save()
        with self.assertRaises(AssertionError):mod.verify(self.d)
    def test_extra_accept_rejected(self):
        self.events.append(dict(event="tcp-accept",family=6,leaf="DIRECT"));self.save()
        with self.assertRaises(AssertionError):mod.verify(self.d)
    def test_timeout_not_positive(self):
        p=self.d/"batch-6.txt";p.write_text(p.read_text().replace("TCP_status=OK","TCP_status=IO_FAILED"))
        with self.assertRaises(AssertionError):mod.verify(self.d)
