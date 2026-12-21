Feature: Deterministic in-memory Skill scanning
  The scan engine consumes controlled documents and immutable limits.
  Resource, structure, content, and frontmatter failures close the scan without
  touching the filesystem, network, environment, or artifact contents.

  Scenario: A valid controlled document set passes deterministically
    Given a valid in-memory Skill document set
    When the document set is scanned repeatedly
    Then the scan passes without findings or input mutation

  Scenario: Resource budgets stop oversized document sets before content scanning
    Given document sets beyond each resource budget
    When each document set is scanned
    Then the matching resource code is reported and iteration stops at the file cap

  Scenario: Duplicate paths and a missing entrypoint fail closed
    Given equivalent duplicate paths and a document set without SKILL.md
    When the structural document sets are scanned
    Then duplicate_path and entrypoint_missing are returned

  Scenario: Invalid UTF-8 and executable content are rejected
    Given documents with invalid UTF-8 and executable signatures
    When the documents are scanned
    Then invalid_utf8 and hidden_executable findings are returned

  Scenario: Frontmatter failures map to stable scan codes
    Given SKILL.md documents with missing and rejected frontmatter
    When each entrypoint is scanned
    Then missing and malicious frontmatter findings are distinguished

  Scenario: Invalid arguments never become a passing scan
    Given malformed limits, documents, and caller arguments
    When the invalid scans are attempted
    Then each call raises a type or value error instead of passing
