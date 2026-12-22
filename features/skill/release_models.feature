Feature: Enforce the release lifecycle within one signing-key trust domain
  The guarantee covers ordinary callers of the public API. Under user decision A,
  same-process code execution, private-symbol introspection/imports, global rewrites, and monkeypatching are out of scope; R-003 is not claimed.
  Scenario: A lifecycle advances with fixed trusted authority
    Given a trusted release lifecycle and proof
    When the release advances through verified and published
    Then states advance only in order and atomic proof snapshots are retained
  Scenario: Public construction and caller authority replacement are rejected
    Given a trusted release lifecycle and proof
    When public construction and caller authority replacement are attempted
    Then no forged value or replacement authority produces a trusted state
  Scenario: Cross-bound proofs and unregistered authorities fail closed
    Given a trusted release lifecycle and proof
    When proofs from another binding or unregistered authority are verified
    Then verification fails without creating verified state
  Scenario: Rollback permanently retires the used proof id
    Given a trusted release lifecycle and proof
    When rollback is scanned with the old proof after the reader is emptied
    Then the old proof id is rejected and only a fresh issued proof advances
  Scenario: Lifecycle wrappers for one authority share retired proof ids
    Given a trusted release lifecycle and proof
    When a second lifecycle for the same authority scans the retired proof
    Then only a fresh issued proof advances the second lifecycle
  Scenario: Rollback invalidates verified branches from the prior generation
    Given a trusted release lifecycle and proof
    When another branch rolls back after an earlier branch was verified
    Then the stale verified branch is rejected and a post-rollback fresh proof advances
  Scenario: Deprecation preserves history and rollback creates a new draft
    Given a trusted release lifecycle and proof
    When the published release is deprecated and rolled back
    Then the deprecated fact retains its snapshot and rollback is a new draft
