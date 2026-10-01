import unittest
from core.attack_blackboard import AttackBlackboard
from core.hypothesis_engine import HypothesisReasoningEngine, SecurityHypothesis


class TestAttackBlackboardAndHypothesisEngine(unittest.TestCase):
    def setUp(self):
        self.blackboard = AttackBlackboard(target_host="192.168.200.128", target_url="http://192.168.200.128/dvwa/login.php")

    def test_record_service_and_infra_hypotheses(self):
        self.blackboard.record_service(port=445, service_name="samba", banner="Samba 3.0.20-Debian")
        self.blackboard.record_service(port=3632, service_name="distcc", banner="distccd v1")
        self.blackboard.record_service(port=5900, service_name="vnc", banner="RFB 003.003")
        self.blackboard.record_service(port=80, service_name="http", banner="Apache/2.2.8")

        infra_targets = self.blackboard.get_infrastructure_targets()
        ports = [t["port"] for t in infra_targets]
        self.assertIn(445, ports)
        self.assertIn(3632, ports)
        self.assertIn(5900, ports)
        self.assertNotIn(80, ports)  # Web port excluded from Track A

        hypotheses = HypothesisReasoningEngine.generate_infrastructure_hypotheses(
            target_host="192.168.200.128",
            open_ports=ports,
        )
        classes = [h.vulnerability_class for h in hypotheses]
        self.assertIn("RCE", classes)  # Samba and Distcc
        self.assertIn("DefaultCreds", classes)  # VNC

    def test_record_endpoints_and_web_hypotheses(self):
        endpoints = [
            {"url": "http://192.168.200.128/dvwa/vulnerabilities/sqli/?id=1&Submit=Submit", "method": "GET", "params": ["id", "Submit"]},
            {"url": "http://192.168.200.128/dvwa/vulnerabilities/xss_r/?name=test", "method": "GET", "params": ["name"]},
            {"url": "http://192.168.200.128/dvwa/vulnerabilities/exec/", "method": "POST", "params": ["ip", "submit"]},
            {"url": "http://192.168.200.128/dvwa/vulnerabilities/fi/?page=include.php", "method": "GET", "params": ["page"]},
        ]
        hypotheses = HypothesisReasoningEngine.generate_web_hypotheses(endpoints)
        
        tools_map = {h.parameter: h.recommended_tool for h in hypotheses if h.parameter}
        self.assertEqual(tools_map.get("id"), "sqlmap")
        self.assertEqual(tools_map.get("name"), "dalfox")
        self.assertEqual(tools_map.get("ip"), "direct_dast")
        self.assertEqual(tools_map.get("page"), "direct_dast")

    def test_chain_hypothesis(self):
        lfi_finding = {
            "title": "Local File Inclusion (/etc/passwd)",
            "target": "http://192.168.200.128/dvwa/vulnerabilities/fi/?page=include.php",
            "parameter": "page",
        }
        chained = HypothesisReasoningEngine.chain_hypothesis(lfi_finding)
        self.assertIsNotNone(chained)
        self.assertEqual(chained.vulnerability_class, "RCE")


if __name__ == "__main__":
    unittest.main()
