Feature: Caller-scoped content-addressed artifact storage
  Scenario: Repeated writes preserve one immutable caller-scoped artifact
    Given an empty in-memory artifact store and two caller scopes
    When a caller stores exact bytes repeatedly and attempts invalid writes
    Then the original record and bytes remain idempotent and invalid writes change nothing

  Scenario: Reads verify stored content and hide other callers
    Given an empty in-memory artifact store and two caller scopes
    When reads are attempted by the owner, another caller, and after internal corruption
    Then missing and foreign reads are indistinguishable and corrupt content is rejected
