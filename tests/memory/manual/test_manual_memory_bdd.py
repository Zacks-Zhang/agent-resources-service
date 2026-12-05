"""Gherkin 验收：绑定 features/memory/manual_memory.feature 的全部场景。"""

from pytest_bdd import scenarios

pytest_plugins = ["memory.manual.bdd_steps"]

scenarios("../../../features/memory/manual_memory.feature")
