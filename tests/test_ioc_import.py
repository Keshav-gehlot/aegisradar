import importlib.util, json, tempfile, unittest
from pathlib import Path
SCRIPT=Path(__file__).resolve().parents[1]/"scripts"/"import-iocs.py"
SPEC=importlib.util.spec_from_file_location("import_iocs",SCRIPT)
module=importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(module)

class IocImporterTests(unittest.TestCase):
    def record(self):
        return {"type":"ipv4","value":"203.0.113.77","source":"local-fixture","confidence":60,
                "first_seen":"2026-12-01T00:00:00Z","expires_at":"2027-02-01T00:00:00Z"}
    def test_loopback_url_allowed(self):
        self.assertEqual(module.validate_api_url("http://127.0.0.1:8000/"),"http://127.0.0.1:8000")
    def test_remote_url_rejected(self):
        with self.assertRaises(ValueError): module.validate_api_url("http://example.com")
    def test_feed_accepts_type_alias(self):
        payload=module.normalize_record(self.record(),1)
        self.assertEqual(payload["indicator_type"],"ipv4")
    def test_timezone_is_required(self):
        item=self.record(); item["first_seen"]="2026-12-01T00:00:00"
        with self.assertRaises(ValueError): module.normalize_record(item,1)
    def test_expiry_order_checked(self):
        item=self.record(); item["expires_at"]="2026-11-01T00:00:00Z"
        with self.assertRaises(ValueError): module.normalize_record(item,1)
    def test_boolean_confidence_rejected(self):
        item=self.record(); item["confidence"]=True
        with self.assertRaises(ValueError): module.normalize_record(item,1)
    def test_empty_feed_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"feed.json"; path.write_text("[]")
            with self.assertRaises(ValueError): module.load_feed(path)

if __name__=="__main__": unittest.main()
