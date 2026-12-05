"""Gherkin 验收：绑定 features/model/model_registry_sync.feature 的全部 23 个场景。"""

from pytest_bdd import scenarios

pytest_plugins = ["model.sync.bdd_steps"]

scenarios("../../../features/model/model_registry_sync.feature")
