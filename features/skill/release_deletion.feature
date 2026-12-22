Feature: Revoke artifacts and plan immutable release deletion
  The deletion and revocation boundary covers ordinary callers of the public API.
  Releases remain immutable audit facts, revocation stays an independent fact, and
  cleanup cannot run before new resolution is blocked or remove a retained artifact.

  Scenario: Independent caller-scoped facts derive revocation
    Given caller-scoped revocation facts
    When revocation is derived for matching and foreign callers
    Then only the exact caller and subject digest are revoked

  Scenario: Revocation references bind every field
    Given two revocation facts in arbitrary order
    When their revocation reference is derived in both orders
    Then the digest is order-independent and sensitive to every business field

  Scenario: Deletion plans protect retained artifacts and audit state
    Given trustworthy published and deprecated releases
    When deletion is planned and cleanup is scheduled with a newly retained digest
    Then retained artifacts stay protected and release evidence is unchanged

  Scenario: Deletion boundaries fail closed
    Given real lifecycle stages and forged release objects
    When invalid deletion and revocation boundaries are attempted
    Then every invalid boundary is rejected without mutating earlier values
