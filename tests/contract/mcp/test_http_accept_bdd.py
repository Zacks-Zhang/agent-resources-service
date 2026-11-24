from pytest_bdd import scenarios

pytest_plugins = ["http_accept_bdd_steps"]

scenarios("../../../features/mcp/http_accept.feature")
