Feature: Deterministic per-source protection
  Scenario: One source bucket refills with integer milliseconds
    Given a deterministic caller source guard
    When its token bucket drains and refills
    Then its retry bound is exact and caller isolation is preserved
