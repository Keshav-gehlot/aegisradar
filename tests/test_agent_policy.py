import unittest
from agent_orchestrator.policy import Policy,authorize_action,authorize_target

class AgentPolicyTests(unittest.TestCase):
    def test_lab_service_url_allowed(self):
        self.assertTrue(authorize_target("http://juice-shop:3000/"))
    def test_loopback_proxy_allowed(self):
        self.assertTrue(authorize_target("http://127.0.0.1:8080/"))
    def test_public_host_rejected(self):
        self.assertFalse(authorize_target("http://example.com:8080"))
    def test_lookalike_host_rejected(self):
        self.assertFalse(authorize_target("juice-shop.attacker.invalid:3000"))
    def test_unapproved_port_rejected(self):
        self.assertFalse(authorize_target("http://localhost:22"))

    def test_proxy_port_not_allowed_on_juice_shop_host(self):
        self.assertFalse(authorize_target("http://juice-shop:8080"))

    def test_target_port_not_allowed_on_loopback_host(self):
        self.assertFalse(authorize_target("http://127.0.0.1:3000"))

    def test_loopback_host_exact_proxy_pair_allowed(self):
        self.assertTrue(authorize_target("http://localhost:8080"))
    def test_missing_port_rejected(self):
        self.assertFalse(authorize_target("juice-shop"))
    def test_non_http_scheme_rejected(self):
        self.assertFalse(authorize_target("file:///etc/passwd"))
    def test_https_scheme_rejected(self):
        self.assertFalse(authorize_target("https://localhost:8080"))
    def test_credentials_rejected(self):
        self.assertFalse(authorize_target("http://user:pass@localhost:8080"))
    def test_path_rejected(self):
        self.assertFalse(authorize_target("http://juice-shop:3000/admin"))
    def test_query_rejected(self):
        self.assertFalse(authorize_target("http://juice-shop:3000/?x=1"))
    def test_fragment_rejected(self):
        self.assertFalse(authorize_target("http://juice-shop:3000/#fragment"))
    def test_action_allowed_inside_budgets(self):
        self.assertEqual(authorize_action("juice-shop:3000","read_only_probe",0),(True,"allowed"))
    def test_arbitrary_action_rejected(self):
        self.assertEqual(authorize_action("juice-shop:3000","shell",0),(False,"action_not_permitted"))
    def test_action_budget_enforced(self):
        p=Policy(max_actions_per_run=2)
        self.assertEqual(authorize_action("juice-shop:3000","health_check",2,p),(False,"run_budget_exceeded"))
    def test_rate_budget_enforced(self):
        p=Policy(max_requests_per_minute=4)
        self.assertEqual(authorize_action("juice-shop:3000","health_check",0,p,4),(False,"request_rate_budget_exceeded"))
    def test_negative_counters_rejected(self):
        self.assertEqual(authorize_action("juice-shop:3000","health_check",-1),(False,"invalid_budget_state"))

if __name__=="__main__": unittest.main()
