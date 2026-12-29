import importlib.util,json,tempfile,unittest
from pathlib import Path
spec=importlib.util.spec_from_file_location('drain',Path(__file__).with_name('wait-drain.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class DrainTests(unittest.TestCase):
    def events(self,nclose):
        return [dict(event='stream-accept',connection=i) for i in range(4)]+[dict(event='stream-close',connection=i) for i in range(nclose)]
    def test_requires_actual_four_closes(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'events';p.write_text('\n'.join(map(json.dumps,self.events(3))))
            with self.assertRaises(AssertionError):m.wait(p,seconds=.15,quiet=0)
    def test_complete_real_record_set(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'events';p.write_text('\n'.join(map(json.dumps,self.events(4))))
            m.wait(p,seconds=1,quiet=0)
if __name__=='__main__':unittest.main()
