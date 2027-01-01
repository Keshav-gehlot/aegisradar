import json,tempfile,unittest
from pathlib import Path
import numpy as np
from ml_nids.baseline import FEATURES,load_dataset,train_and_evaluate

class BaselineTests(unittest.TestCase):
    def dataset(self,directory,with_groups=False):
        rows=[]
        for g in range(8):
            for label in (0,1):
                i=g+1; scale=1 if label==0 else 8
                row={"duration_ms":i*scale,"packets":(i+2)*scale,"bytes":(i+10)*scale*100,
                     "mean_packet_size":(i+32)*scale,"bytes_per_second":(i+50)*scale*10,"label":label}
                if with_groups: row["capture_id"]=f"capture-{g}"
                rows.append(row)
        path=Path(directory)/"flows.json"; path.write_text(json.dumps(rows),encoding="utf-8"); return path
    def test_random_split_smoke(self):
        with tempfile.TemporaryDirectory() as d:
            x,y=load_dataset(self.dataset(d)); model,m=train_and_evaluate(x,y,n_estimators=20)
            self.assertEqual(m["split_strategy"],"stratified_random"); self.assertEqual(m["train_samples"]+m["test_samples"],16)
            self.assertIn("roc_auc",m); self.assertTrue(hasattr(model,"predict"))
    def test_grouped_capture_split_no_overlap(self):
        with tempfile.TemporaryDirectory() as d:
            x,y,g=load_dataset(self.dataset(d,True),"capture_id"); model,m=train_and_evaluate(x,y,groups=g,n_estimators=20)
            self.assertEqual(m["split_strategy"],"grouped_holdout"); self.assertEqual(m["group_overlap_count"],0)
            self.assertGreater(m["train_group_count"],0); self.assertGreater(m["test_group_count"],0)
    def test_required_group_field(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): load_dataset(self.dataset(d),"session_id")
    def test_group_split_requires_both_classes_in_both_sets(self):
        x=np.asarray([[1,2,3,4,5],[2,3,4,5,6],[8,9,10,11,12],[9,10,11,12,13]],float)
        y=np.asarray([0,0,1,1]); g=np.asarray(["a","b","c","d"])
        with self.assertRaises(ValueError): train_and_evaluate(x,y,groups=g,n_estimators=10)
    def test_missing_feature(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"bad.json"; p.write_text(json.dumps([{"label":0}]))
            with self.assertRaises(ValueError): load_dataset(p)
    def test_non_finite_feature(self):
        with tempfile.TemporaryDirectory() as d:
            rows=[]
            for label in (0,1):
                for _ in range(2):
                    row={k:1 for k in FEATURES}; row["label"]=label; rows.append(row)
            rows[0]["bytes"]=float("nan"); p=Path(d)/"bad.json"; p.write_text(json.dumps(rows))
            with self.assertRaises(ValueError): load_dataset(p)
    def test_single_class(self):
        with tempfile.TemporaryDirectory() as d:
            rows=[]
            for _ in range(4):
                row={k:1 for k in FEATURES}; row["label"]=0; rows.append(row)
            p=Path(d)/"single.json"; p.write_text(json.dumps(rows))
            with self.assertRaises(ValueError): load_dataset(p)

if __name__=="__main__": unittest.main()
