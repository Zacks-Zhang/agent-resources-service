from pytest_bdd import scenarios

pytest_plugins = ["extension_namespace_bdd_steps"]

scenarios("../../../features/mcp/extension_namespace.feature")
