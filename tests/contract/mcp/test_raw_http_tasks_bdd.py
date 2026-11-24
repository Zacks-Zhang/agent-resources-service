from pytest_bdd import scenarios

pytest_plugins = ["raw_bdd_steps"]

scenarios("../../../features/mcp/raw_http_tasks_vectors.feature")
