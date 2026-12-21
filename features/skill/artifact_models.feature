Feature: Immutable Skill root artifacts and deterministic content digests
  Scenario: A frozen version recomputes and verifies the same digest
    Given a caller-scoped immutable SkillVersion fixture
    When its digest is recomputed from stored fields and from reversed files
    Then the stored files are canonical and both versions remain equal
