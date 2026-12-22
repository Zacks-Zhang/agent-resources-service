Feature: Resolve publish evidence from immutable server records
  Scenario: Complete verified evidence is normalized from reader records
    Given a complete verification target and recording evidence reader
    When the resolver loads dependency closure, scan report, and signature provenance
    Then complete evidence is rebuilt from the returned records in fixed order

  Scenario: Missing references are rejected before any read
    Given a verification target with one missing evidence reference
    When resolution is attempted
    Then the domain rejects it without reading the reader

  Scenario: Misbound, unverified, or failed scan records are rejected
    Given misbound, unverified, and failed scan record cases
    When each invalid record is resolved
    Then every invalid record is rejected with the stable domain error
