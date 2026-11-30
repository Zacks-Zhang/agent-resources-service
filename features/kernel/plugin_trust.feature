Feature: Plugin trust registry and revocation closure
  Plugin execution trusts an immutable artifact only while the current signed
  view, every applicable policy, its anchor chain, and the union of
  revocations agree. Historical positive verification never survives a later
  revocation or an expired, missing, or unverifiable view.

  Scenario: SYSTEM, tenant, and caller policies are intersected
    Given active SYSTEM, tenant, and caller plugin trust policies
    When an artifact signature satisfies every policy without revocation
    Then the artifact is trusted for the caller

  Scenario: Missing or incompatible policy layers fail closed
    Given a plugin artifact evaluation without a usable SYSTEM policy
    When another policy layer permits the artifact
    Then evaluation is denied as policy unavailable
    And an incompatible runtime, algorithm, signature threshold, or trust level is denied

  Scenario: Revocations are unioned across scopes
    Given artifact revocations in SYSTEM, tenant, and caller scopes
    When any lower scope policy would otherwise allow the artifact
    Then every matching revocation denies the artifact
    And a lower policy cannot restore trust

  Scenario: Signing key revocation is threshold aware
    Given a policy requiring two signatures from two active signing keys
    When one signing key is revoked
    Then a new evaluation with only the remaining signature is denied
    And an artifact with another valid signature still meeting the threshold is trusted

  Scenario: Root revocation cascades through signing keys and policies
    Given a trust root with signing keys and delegated policies
    When the trust root is revoked
    Then every signature and policy anchored below that root loses positive trust
    And an unrelated trust root remains usable

  Scenario: Artifact revocation is exact and scope bound
    Given a revoked plugin artifact digest
    When the evaluation uses a different plugin, digest, tenant, or caller
    Then the unrelated or out-of-scope artifact is not treated as revoked

  Scenario: Duplicate and out of order events cannot restore trust
    Given a consumer has applied a revocation event
    When an older duplicate, stale positive view, or same sequence with different payload arrives
    Then the revocation remains effective
    And the event is classified without advancing the consumer cursor

  Scenario: Event gaps stop one scope until paginated replay closes them
    Given a consumer expects the next trust sequence
    When it receives a later sequence
    Then the event is recorded as a gap and not applied
    And bounded replay applies each contiguous page once
    And another scope can continue independently

  Scenario: Expired and stale signed views fail closed
    Given a registry view that is expired, older than the local revision, tampered, or missing its revocation index
    When an execution surface attempts to use the view
    Then the view is refused as unavailable
    And no cached positive decision is accepted

  Scenario: A current revocation invalidates cached positive trust
    Given an artifact was previously verified under an older revision
    When the current revision revokes its digest or signing chain
    Then the cached positive decision is stale and inaccessible
    And a historical verified flag cannot restore trust

  Scenario: Registry mutation is one atomic fact, event, audit, index, and view commit
    Given a valid registry mutation request
    When any fact, sequence, event, audit, index, view, signature, or request receipt write fails
    Then no revision, sequence, event, or audit is partially committed
    And an exact request replay is non-mutating while a changed payload for the same request is rejected

  Scenario: PostgreSQL RLS isolates caller and tenant trust facts
    Given trust facts in two tenants and two callers of the same tenant
    When an application role reads or writes without a complete matching scope
    Then it sees no foreign fact or revision
    And it cannot insert, update, or delete a foreign truth

  Scenario: Concurrent nodes observe one registry revision and scope sequence
    Given independent registry sessions propose the same next mutation
    When they race
    Then one transaction commits one continuous revision and sequence
    And every loser fails without partial facts, events, audits, or indexes
