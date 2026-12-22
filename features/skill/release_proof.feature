Feature: Issue and verify server-signed release evidence proofs
  The trust boundary covers ordinary callers of the public API. Under user decision A,
  arbitrary same-process code execution, module/private-symbol introspection or imports,
  global rewrites, and monkeypatching are explicitly outside this guarantee.

  Scenario: Verified evidence yields a durable immutable proof
    Given a complete verified evidence reader
    When the verification authority issues a proof
    Then the proof verifies from its signed snapshot and yields one capability

  Scenario: Exact evidence types are required
    Given malicious evidence subclasses and mutable reader state
    When resolution or proof issuance is attempted
    Then non-exact values are rejected and trusted snapshots stay unchanged

  Scenario: Ordinary public callers cannot mint a trusted authority
    Given a complete verified evidence reader
    When ordinary public authority construction is attempted
    Then public and unregistered authority instances are rejected

  Scenario: Capability consumption returns one atomic proof and evidence snapshot
    Given a complete verified evidence reader
    When a capability is consumed through the public API
    Then the returned immutable snapshot carries the authenticated proof and evidence
    And replaying the capability is rejected
