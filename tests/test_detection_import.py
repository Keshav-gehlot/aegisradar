import importlib.util,json,tempfile,unittest
from pathlib import Path
SCRIPT=Path(__file__).resolve().parents[1]/"scripts"/"import-detections.py"
SPEC=importlib.util.spec_from_file_location("import_detections",SCRIPT)
module=importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(module)

class DetectionImporterTests(unittest.TestCase):
    def record(self):
        return {"flow_id":"1"*24,"model_artifact_sha256":"a"*64,"predicted_label":1,
            "class_scores":{"0":0.2,"1":0.8},
            "score_semantics":"uncalibrated_random_forest_probability",
            "review_status":"model_output_requires_analyst_review",
            "scored_at":"2027-01-01T00:00:00Z"}
    def file(self, data):
        tmp=tempfile.TemporaryDirectory(); path=Path(tmp.name)/"predictions.json"
        path.write_text(json.dumps(data),encoding="utf-8")
        return tmp,path
    def test_loopback_url_allowed(self):
        self.assertEqual(module.validate_api_url("http://127.0.0.1:8000/"),"http://127.0.0.1:8000")
    def test_remote_url_rejected(self):
        with self.assertRaises(ValueError): module.validate_api_url("http://example.com:8000")
    def test_valid_scorer_output(self):
        row=self.record(); tmp,path=self.file({"model_artifact_sha256":"a"*64,"predictions":[row]})
        try:
            rows,digest=module.load_prediction_file(path)
            self.assertEqual(len(rows),1); self.assertEqual(digest,"a"*64)
        finally: tmp.cleanup()
    def test_pytorch_mlp_score_semantics_allowed(self):
        row=self.record()
        row["score_semantics"]="uncalibrated_pytorch_mlp_probability"
        tmp,path=self.file({"model_artifact_sha256":"a"*64,"predictions":[row]})
        try:
            rows,_=module.load_prediction_file(path)
            self.assertEqual(rows[0]["score_semantics"],"uncalibrated_pytorch_mlp_probability")
        finally: tmp.cleanup()

    def test_model_hash_mismatch_rejected(self):
        row=self.record(); row["model_artifact_sha256"]="b"*64
        tmp,path=self.file({"model_artifact_sha256":"a"*64,"predictions":[row]})
        try:
            with self.assertRaises(ValueError): module.load_prediction_file(path)
        finally: tmp.cleanup()
    def test_integer_prediction_label_is_normalized(self):
        row=self.record()
        tmp,path=self.file({"model_artifact_sha256":"a"*64,"predictions":[row]})
        try:
            rows,_=module.load_prediction_file(path)
            self.assertEqual(rows[0]["predicted_label"],"1")
        finally: tmp.cleanup()
    def test_prediction_label_must_match_highest_score(self):
        row=self.record(); row["predicted_label"]="0"
        tmp,path=self.file({"model_artifact_sha256":"a"*64,"predictions":[row]})
        try:
            with self.assertRaises(ValueError): module.load_prediction_file(path)
        finally: tmp.cleanup()
    def test_bad_score_sum_rejected(self):
        row=self.record(); row["class_scores"]={"0":0.6,"1":0.6}
        tmp,path=self.file({"model_artifact_sha256":"a"*64,"predictions":[row]})
        try:
            with self.assertRaises(ValueError): module.load_prediction_file(path)
        finally: tmp.cleanup()
    def test_execution_review_flag_required(self):
        row=self.record(); row["review_status"]="auto_approved"
        tmp,path=self.file({"model_artifact_sha256":"a"*64,"predictions":[row]})
        try:
            with self.assertRaises(ValueError): module.load_prediction_file(path)
        finally: tmp.cleanup()
    def test_empty_predictions_rejected(self):
        tmp,path=self.file({"model_artifact_sha256":"a"*64,"predictions":[]})
        try:
            with self.assertRaises(ValueError): module.load_prediction_file(path)
        finally: tmp.cleanup()

if __name__=="__main__": unittest.main()
