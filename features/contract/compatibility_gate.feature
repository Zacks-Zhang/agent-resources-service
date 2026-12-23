Feature: Explainable additive contract compatibility gate
  Contract updates are classified against the committed compatibility manifest.
  Only explicitly proven additive changes pass under additive-v1; all other
  semantic changes fail with an artifact path and JSON Pointer.

  Scenario: Valid additive contract changes are accepted and summarized
    Given baseline and candidate contract trees with valid additive changes
    When valid additive candidates are checked
    Then compatible additions are reported without rejecting the candidate

  Scenario: Destructive contract changes fail at exact pointers
    Given baseline contract trees and destructive mutations
    When destructive candidates are checked
    Then every destructive mutation fails with its artifact and pointer

  Scenario: Contract encodings are validated before freezing
    Given malformed or unsafe contract artifacts
    When malformed documents are checked
    Then each invalid encoding is rejected at its artifact

  Scenario: Legacy and added artifact boundaries remain strict
    Given legacy or added-artifact compatibility scenarios
    When policy and artifact boundaries are checked
    Then only frozen supported additions are accepted
