from pytest_bdd import scenarios

pytest_plugins = ["trust_steps", "api_bdd_steps"]

scenarios("../../../features/mcp/capability_trust.feature")
