Feature: Application MCP control plane wiring over real PostgreSQL
  Scenario: Injected refresh ports publish a capability view through the real app
    Given a PostgreSQL server with identity, memory and mcp migration targets
    When the application starts with complete settings and injected refresh ports
    And caller admin replaces the workspace bindings
    And the caller refreshes capability snapshots with injected ports
    Then the refresh task succeeds and publishes head and pinned view
    When a platform admin revokes the signing key
    Then the head reports the revoked key as unusable and event replay returns both revisions
  Scenario: Default refresh ports fail closed while management endpoints stay available and authenticated
    Given a PostgreSQL server with identity, memory and mcp migration targets
    When the application starts with complete settings and default refresh ports
    And caller admin replaces the workspace bindings
    And the caller refreshes capability snapshots with default ports
    Then the refresh task fails closed and management endpoints stay wired
    And unauthenticated and unauthorized management requests are rejected without leaking secrets
