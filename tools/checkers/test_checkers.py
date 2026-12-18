import pathlib,sys,tempfile,unittest
sys.path.insert(0,str(pathlib.Path(__file__).parent))
import range_accounting as ra, classification_reconcile as cr, export_census as ec
class T(unittest.TestCase):
 def test_gaps_and_remainder(self):
  r=ra.account([(0,10,"a"),(15,5,"b")],total=30)
  self.assertEqual((r["covered"],r["gap_bytes"],r["remainder"]),(15,5,15))
 def test_overlap_refused(self):
  with self.assertRaises(ValueError): ra.account([(0,10,"a"),(9,5,"b")])
 def test_denominator_refused(self):
  with self.assertRaises(ValueError): cr.reconcile({("x","a"):"host"},{("x","b"):"host"})
 def test_override_named(self):
  r=cr.reconcile({("x.dll","F"):"host",("x.dll","G"):"host"},{("x.dll","F"):"hle",("x.dll","G"):"host"})
  self.assertEqual(r["transitions"],{("host","hle"):1})
 def test_census_catches_flag_and_missing(self):
  with tempfile.TemporaryDirectory() as d:
   d=pathlib.Path(d); (d/"a.txt").write_text("hello\n")
   (d/"i.tsv").write_text("name\tchars\tfailed\na\t6\t1\nb\t3\t0\n")
   n,p=ec.census(d/"i.tsv",d); self.assertEqual(n,2); self.assertEqual(len(p),2)
if __name__=="__main__": unittest.main()
