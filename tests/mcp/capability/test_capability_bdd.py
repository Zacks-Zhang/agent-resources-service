from pytest_bdd import scenarios

pytest_plugins = ["capability_steps"]

scenarios("../../../features/mcp/capability_control_plane.feature")
