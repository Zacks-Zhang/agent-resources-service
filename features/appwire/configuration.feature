Feature: Application configuration
  Scenario: Complete environment produces immutable settings
    Given a complete application environment
    When the application settings are loaded from the environment
    Then the settings expose every configured value
    And the settings are immutable and hide secrets in their representation

  Scenario: Missing required variables are reported without values
    Given an application environment missing the HMAC key and the mcp database URL
    When loading the application settings is rejected
    Then the configuration error lists the missing variables
    And the configuration error does not reveal any configured value

  Scenario: Invalid URL schemes and a short HMAC key are rejected without values
    Given an application environment with invalid database URL schemes and a short HMAC key
    When loading the application settings is rejected
    Then the configuration error lists the invalid variables
    And the configuration error does not reveal any configured value

  Scenario: Out-of-range database pool settings are rejected without values
    Given an application environment with out-of-range database pool settings
    When loading the application settings is rejected
    Then the configuration error lists the out-of-range variables
    And the configuration error does not reveal any configured value
