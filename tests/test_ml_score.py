import json,tempfile,unittest
from pathlib import Path
import joblib
from ml_nids.baseline import FEATURES,train_and_evaluate
from ml_nids.score import load_flows,score_flows

class FlowScoringTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        rows=[]
        for i in range(8):
            for label in (0,1):
                scale=1 if label==0 else 8
                rows.append({"duration_ms":(i+1)*scale,"packets":(i+2)*scale,
                    "bytes":(i+10)*scale*100,"mean_packet_size":(i+32)*scale,
                    "bytes_per_second":(i+50)*scale*10,"label":label})
        x=[[r[k] for k in FEATURES] for r in rows]
        y=[r["label"] for r in rows]
        self.model,_=train_and_evaluate(__import__("numpy").asarray(x),__import__("numpy").asarray(y),n_estimators=20)
        self.model_path=self.root/"model.joblib"
        joblib.dump({"schema_version":1,"model":self.model,"features":FEATURES,"classes":[0,1]},self.model_path)
        self.flows_path=self.root/"flows.json"
        flow={"flow_id":"1"*24,"src_ip":"192.0.2.1","dst_ip":"203.0.113.77",
              "duration_ms":10,"packets":2,"bytes":100,"mean_packet_size":50,
              "bytes_per_second":10}
        self.flows_path.write_text(json.dumps([flow]),encoding="utf-8")
    def tearDown(self): self.tmp.cleanup()
    def test_scoring_returns_reviewable_result(self):
        results,digest=score_flows(self.model_path,self.flows_path)
        self.assertEqual(len(results),1)
        self.assertEqual(results[0]["flow_id"],"1"*24)
        self.assertIsInstance(results[0]["predicted_label"], str)
        self.assertIn(results[0]["predicted_label"], results[0]["class_scores"])
        self.assertEqual(len(digest),64)
        self.assertEqual(results[0]["score_semantics"],"uncalibrated_random_forest_probability")
        self.assertEqual(results[0]["review_status"],"model_output_requires_analyst_review")
        self.assertAlmostEqual(sum(results[0]["class_scores"].values()),1.0,places=5)
    def test_invalid_flow_id_rejected(self):
        data=json.loads(self.flows_path.read_text()); data[0]["flow_id"]="bad"
        self.flows_path.write_text(json.dumps(data))
        with self.assertRaises(ValueError): load_flows(self.flows_path)
    def test_missing_features_rejected(self):
        data=json.loads(self.flows_path.read_text()); del data[0]["bytes"]
        self.flows_path.write_text(json.dumps(data))
        with self.assertRaises(ValueError): load_flows(self.flows_path)
    def test_wrong_artifact_schema_rejected(self):
        bad=self.root/"bad.joblib"; joblib.dump({"schema_version":9},bad)
        with self.assertRaises(ValueError): score_flows(bad,self.flows_path)

if __name__=="__main__": unittest.main()
