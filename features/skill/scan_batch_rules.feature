Feature: Deterministic document rules and isolated batch scanning
  Pure document rules remain deterministic over controlled inputs, and batch
  scanning rejects malformed batches before invoking independent Skill scans.

  Scenario: Pure document rules combine findings independently of input order
    Given controlled documents with combined rule failures
    When the document rules and scan engine evaluate the documents in different orders
    Then the ordered findings and engine result are identical without mutating inputs

  Scenario: Batch structure is rejected before any scan callback
    Given malformed batch inputs that violate size, identity, or pair structure
    When batch scanning rejects the inputs
    Then every rejection occurs before any scan callback

  Scenario: Batch execution preserves order and isolates failures
    Given an ordered batch whose scanner succeeds, fails, and throws
    When the batch is scanned once
    Then later items still run and only the failing item receives a stable error code
