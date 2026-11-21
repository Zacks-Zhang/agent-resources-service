Feature: Health check
  Scenario: Service is healthy
    Given the service is running
    When a client requests the health endpoint
    Then the response reports a healthy service
