Feature: Application startup lifecycle

  Scenario: Complete settings start the app, apply expand migrations and report ready
    Given a PostgreSQL server with identity, memory and mcp migration targets
    When the application starts with complete settings
    Then health is live and readiness reports every domain ok
    And every domain records its expand migrations in history
    When the application stops
    Then the runtime is closed and all pools are released idempotently

  Scenario: Missing or invalid configuration fails the factory without leaking values
    Given an environment missing required startup variables
    When the application factory loads settings from the environment
    Then configuration fails listing the missing variables without values
    Given an environment with an invalid startup variable
    When the application factory loads settings from the environment
    Then configuration fails listing the invalid variable without values

  Scenario: Migration failure aborts startup with an explicit sanitized error
    Given settings whose identity expand migration SQL fails in a temporary root
    When the application starts with those settings
    Then startup fails with an explicit sanitized error
