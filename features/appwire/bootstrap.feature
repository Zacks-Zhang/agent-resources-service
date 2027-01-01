Feature: Application bootstrap primitives

  Scenario: Expand migrations apply every domain once and replay as a no-op
    Given a PostgreSQL server with identity, memory and mcp migration targets
    When the application expand migrations run for the first time
    Then every expand revision is reported as applied and recorded in domain history
    When the application expand migrations run again
    Then every expand revision is reported as already applied without new history rows

  Scenario: Connection pools reach each domain role and close idempotently
    Given a PostgreSQL server with identity, memory and mcp migration targets
    When the composition creates the domain connection pools
    Then each domain pool connects as its own application role and closes idempotently

  Scenario: Migration failures fail closed with the domain and without leaking secrets
    Given a PostgreSQL server with identity, memory and mcp migration targets
    When the identity expand migrations use a wrong password
    Then the bootstrap error names the identity domain and revision without leaking secrets
    Given a temporary migrations root whose identity migration SQL fails
    Then the expand migrations fail naming identity, revision 8 and the failed migration

  Scenario: Missing psql or invalid migrations layout is rejected explicitly
    Given application settings without an executable psql binary
    Then the expand migrations are rejected with "psql executable is not available"
    Given application settings whose migrations root is not named migrations
    Then the expand migrations are rejected with "must be named 'migrations'"
    Given application settings whose migrations root lacks the memory directory
    Then the expand migrations are rejected with "migration directory for domain memory is missing"
