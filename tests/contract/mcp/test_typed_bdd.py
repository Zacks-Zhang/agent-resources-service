from pytest_bdd import scenarios

pytest_plugins = ["typed_bdd_steps"]

scenarios("../../../features/mcp/pydantic_types.feature")
