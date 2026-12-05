"""Gherkin 验收：绑定 features/knowledge/knowledge_text.feature 的全部场景。"""

from pytest_bdd import scenarios

pytest_plugins = [
    "knowledge.text.bdd_steps",
    "knowledge.text.bdd_steps_platform",
    "knowledge.text.bdd_steps_runtime",
]

scenarios("../../../features/knowledge/knowledge_text.feature")
