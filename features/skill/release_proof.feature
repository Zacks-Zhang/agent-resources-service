Feature: Issue and verify server-signed release evidence proofs
  Scenario: Verified evidence yields a durable immutable proof
    Given a complete verified evidence reader
    When the verification authority issues a proof
    Then the proof verifies from its signed snapshot and yields one capability

  Scenario: Exact evidence types are required
    Given malicious evidence subclasses and mutable reader state
    When resolution or proof issuance is attempted
    Then non-exact values are rejected and trusted snapshots stay unchanged
