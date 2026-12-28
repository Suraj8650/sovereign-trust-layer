from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy" / "helm" / "sovereign-trust-layer"


class HelmDeploymentContractTests(unittest.TestCase):
    def test_gateway_state_and_single_replica_constraints_are_explicit(self):
        values = (CHART / "values.yaml").read_text(encoding="utf-8")
        deployment = (CHART / "templates" / "gateway-deployment.yaml").read_text(encoding="utf-8")
        pvc = (CHART / "templates" / "gateway-pvc.yaml").read_text(encoding="utf-8")
        self.assertIn("replicaCount: 1", values)
        self.assertIn("gateway must remain a single replica", deployment)
        self.assertIn("PersistentVolumeClaim", pvc)
        self.assertIn("APPROVAL_DB_PATH", (CHART / "templates" / "runtime-configmap.yaml").read_text(encoding="utf-8"))

    def test_external_secrets_tls_ingress_and_network_policies_are_present(self):
        values = (CHART / "values.yaml").read_text(encoding="utf-8")
        runtime = (CHART / "templates" / "runtime-configmap.yaml").read_text(encoding="utf-8")
        ingress = (CHART / "templates" / "ingress.yaml").read_text(encoding="utf-8")
        network = (CHART / "templates" / "network-policy.yaml").read_text(encoding="utf-8")
        self.assertIn("existingSecret: gateway-secrets", values)
        self.assertIn("existingSecret: control-plane-secrets", values)
        self.assertIn("https://", runtime)
        self.assertIn("secretName:", ingress)
        self.assertIn("NetworkPolicy", network)
        self.assertIn("externalEgressCIDRs", values)

    def test_customer_database_is_external_and_containers_are_non_root(self):
        values = (CHART / "values.yaml").read_text(encoding="utf-8")
        cp_deployment = (CHART / "templates" / "control-plane-deployment.yaml").read_text(encoding="utf-8")
        self.assertIn("runAsNonRoot: true", values)
        self.assertIn("runAsUser: 10001", values)
        self.assertIn("controlPlane.existingSecret", cp_deployment)
        self.assertFalse(any(p.name.lower().startswith("postgres") for p in (CHART / "templates").glob("*")))


if __name__ == "__main__":
    unittest.main()
