Feature: Typed immutable Skill domain events
  Scenario: A controlled factory produces a deterministic kernel draft
    Given caller-bound source version and revocation inputs
    When controlled factories create events and kernel drafts
    Then the explicit envelope and canonical payload hash remain stable
