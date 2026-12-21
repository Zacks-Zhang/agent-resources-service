Feature: Bounded streaming Skill TAR scanning
  The scanner consumes caller-supplied uncompressed TAR bytes with bounded reads.
  Archive structure, member paths, links, and resource use fail closed before
  supported ordinary files reuse the deterministic S03 content scanner.

  Scenario: Safe ordinary archives pass deterministically
    Given TAR archives containing supported files, directories, and safe hardlinks
    When each archive is scanned repeatedly
    Then each scan passes with the same stable result digest

  Scenario: Safe hardlinks share the caller logical byte budget
    Given an archive whose hardlinks fit physical input but exceed the logical total budget
    When the logical budget scan reaches an aliasing member
    Then total_too_large is returned before consuming later members

  Scenario: Streaming budgets stop before consuming later members
    Given counting streams that cross each TAR resource budget
    When the bounded TAR scans encounter each budget
    Then the matching resource code is returned and no later bytes are read

  Scenario: Extensions and damaged streams fail closed
    Given TAR streams with unsupported extensions, checksum damage, truncation, and trailing bytes
    When the damaged stream is scanned
    Then archive_invalid is returned without trusting the declared payload

  Scenario: Unsafe member paths and links are rejected
    Given TAR streams with escaping aliases, duplicate paths, and invalid hardlink targets
    When each unsafe archive is scanned
    Then zip_slip, duplicate_path, or archive_invalid is returned at the structural boundary

  Scenario: Deterministic S03 failures stop the stream immediately
    Given a TAR stream whose first member violates S03 content rules and has later members
    When the archive is scanned repeatedly
    Then the same ordered content findings and digest are returned after only the first member
