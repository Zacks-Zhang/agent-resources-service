Feature: Enforce the immutable Skill release state machine
  Scenario: A release advances in order and consumes verified evidence
    Given a release target with a valid S11 proof
    When the release advances through verified and published
    Then every state is reached only in order, evidence is retained, and the capability cannot be replayed
  Scenario: Trusted release states cannot be forged or mutated
    Given a release target with a valid S11 proof
    When public construction, subclasses, reflection, and forged tokens are attempted
    Then no forged or mutated value produces a trusted release state
  Scenario: Cross-bound release capabilities fail closed
    Given a release target with a valid S11 proof
    When capabilities bound to another caller, skill, version, digest, or lock are consumed
    Then every cross-bound transition is rejected without creating verified state
  Scenario: Publishing re-verifies the same durable proof
    Given a verified release with consumed evidence
    When publishing is attempted with the wrong authority and then the issuing authority
    Then only a fresh capability from the same durable proof can publish the release
  Scenario: Deprecation preserves evidence and rollback creates a new release
    Given a published release with trusted evidence
    When it is deprecated and a rollback draft is created
    Then deprecation retains evidence and rollback is a new draft requiring fresh proof and capability
