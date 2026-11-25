from pytest_bdd import scenarios

pytest_plugins = ["license_governance_bdd_steps"]

scenarios("../../../features/mcp/license_governance.feature")
