Feature: Health check
  Scenario: Service is healthy
    Given the service is running
    When a client requests the health endpoint
    Then the response reports a healthy service

  Scenario: Service is ready when all database pools respond
    Given the service is running
    When a client requests the readiness endpoint
    Then the response reports a ready service with all domain checks ok
    When a client requests the health endpoint
    Then the response reports a healthy service

  Scenario: Service is not ready when a database pool is unavailable
    Given the service is running with an unreachable runtime database
    When a client requests the readiness endpoint
    Then the response reports a not ready service without leaking database details
    When a client requests the health endpoint
    Then the response reports a healthy service
