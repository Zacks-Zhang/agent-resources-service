Feature: ARS manual memory v1
  Memory is caller-scoped, forgettable state with provenance and valid time. Manual
  writes never depend on an LLM. Every read and write is narrowed by the verified
  actor context, persisted on real PostgreSQL with RLS, and recorded as immutable
  revisions and same-transaction outbox events.

  Scenario: Append an episode synchronously and read it back
    Given a memory space owned by caller A
    When caller A appends an episode that occurred in the past
    Then the episode is confirmed with its content digest
    And reading the episode returns the same content with distinct occurred and observed times
    And the episode append is recorded as a continuous outbox event in the same transaction

  Scenario: Manual items create immutable revisions
    Given a memory space owned by caller A
    When caller A creates a memory item with provenance pointing at an episode
    Then the item is active at revision 1 with the actor's scope
    And a patch creates revision 2 while revision 1 remains immutable
    And both changes are recorded as outbox events

  Scenario: A stale patch keeps a competing revision
    Given a memory item at revision 2
    When the item is patched with expected revision 1
    Then the patch is rejected as revision conflict
    And a competing revision is retained as pending without changing the current revision
    And an administrator can accept or reject the competing revision

  Scenario: Search only returns visible valid memories
    Given items in several scopes, kinds and valid time windows
    When caller A searches with a narrowing user filter and a text query
    Then only active, untombstoned items inside the verified scope are returned
    And the scope, validity and tombstone filters are pushed down into the database query
    And a filter that would widen the scope is rejected as scope violation
    And valid time and observed time are reported separately

  Scenario: Callers and spaces are indistinguishable
    Given caller A and caller B use the same user id in spaces with the same id
    When caller B reads caller A's space, episode, item or task
    Then the result is indistinguishable from an absent resource
    And a search cache entry from one authorization context is never served to another

  Scenario: Forget tombstones synchronously and cleans up asynchronously
    Given a space with items and a warm search cache
    When the space is forgotten
    Then every item is tombstoned with a forget revision before the task is acknowledged
    And search and cache lookups immediately miss the forgotten items
    And the asynchronous task completes with no external cleanup pending
    And forgetting the same space again returns the original task without new events
    And an external provider that cannot confirm deletion leaves the task non-compliant

  Scenario: Export is bounded and scoped
    Given a space with items, revisions and provenance
    When the space is exported with an item limit
    Then the export task produces an artifact with the current item, revision and provenance view
    And an export above the limit fails without a partial artifact
    And the artifact is only readable inside the owning caller scope

  Scenario: Mutating commands are idempotent
    Given a memory space owned by caller A
    When the same command is retried with the same idempotency key and body
    Then the original response is replayed without a second write
    And the same key with a different body is rejected as idempotency conflict
    And a rolled back command leaves no idempotency record or event behind

  Scenario: Caller introspects frozen memory capabilities
    When caller A requests memory capabilities
    Then the capabilities response declares provider builtin-memory protocol 1.0.0
    And the capabilities response declares vector search, extraction and external forget unsupported
    And the capabilities response declares max top k 100

  Scenario: Revision audit pages by keyset up to 100 rows
    Given a memory item with more than 200 revisions
    When an administrator reads revisions following next_after_revision
    Then the pages contain 205 revisions once in ascending order
    And the first two pages have 100 revisions each
    And the final page ends with a null next_after_revision
