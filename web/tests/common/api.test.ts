import { describe, expect, it, vi } from "vitest";
import { ArsApiClient, loadBffSession } from "../../src/api/client";
import { ApiTransportError, ProblemDetailsError } from "../../src/api/problem";
import {
  assertConnectionTestResult,
  assertSecretReference,
  assertTaskView,
  requestScopeForCaller,
  type TaskStatus,
} from "../../src/api/types";
import {
  connectionFixture,
  docsCaller,
  platformCaller,
  secretFixture,
  sessionFixture,
  unknownTaskFixture,
} from "./fixtures";

function captureRequests(
  responseFactory: (request: Request) => Response,
): {
  fetcher: typeof fetch;
  requests: Request[];
} {
  const requests: Request[] = [];
  const fetcher = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(input, init);
    requests.push(request.clone());
    return responseFactory(request);
  }) as typeof fetch;
  return { fetcher, requests };
}

describe("OpenAPI client request scope", () => {
  it("loads the session from the same-origin BFF without a fabricated caller", async () => {
    const { fetcher, requests } = captureRequests(
      () =>
        new Response(JSON.stringify(sessionFixture), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );

    await expect(loadBffSession({ fetcher })).resolves.toEqual(sessionFixture);
    expect(requests[0]?.url).toContain("/api/v1/ui/session");
    expect(requests[0]?.headers.get("X-ARS-Caller-Id")).toBeNull();
    expect(requests[0]?.credentials).toBe("include");
  });

  it("rebuilds the typed scope and caller header after a caller switch", async () => {
    const { fetcher, requests } = captureRequests(
      () =>
        new Response(JSON.stringify(unknownTaskFixture), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    const first = new ArsApiClient(platformCaller, { fetcher });
    const second = new ArsApiClient(docsCaller, { fetcher });

    expect(first.scope).toEqual({
      callerId: platformCaller.callerId,
      tenantId: platformCaller.tenantId,
      scopes: platformCaller.scopes,
      source: "server-session",
    });
    expect(second.scope.scopes).not.toEqual(first.scope.scopes);
    expect(Object.isFrozen(second.scope)).toBe(true);
    expect(Object.isFrozen(second.scope.scopes)).toBe(true);

    await first.getTask("task-shadow-42");
    await second.getTask("task-shadow-42");
    expect(requests[0]?.headers.get("X-ARS-Caller-Id")).toBe(
      platformCaller.callerId,
    );
    expect(requests[1]?.headers.get("X-ARS-Caller-Id")).toBe(
      docsCaller.callerId,
    );
  });

  it("rejects duplicate scopes in the server session", async () => {
    const duplicateScopes = structuredClone(sessionFixture);
    duplicateScopes.callers[0]!.scopes = ["tasks:read", "tasks:read"];
    const { fetcher } = captureRequests(
      () =>
        new Response(JSON.stringify(duplicateScopes), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );

    await expect(loadBffSession({ fetcher })).rejects.toMatchObject({
      problem: { title: "Session contract violation", status: 502 },
    });
    expect(() =>
      requestScopeForCaller({
        ...platformCaller,
        scopes: ["tasks:read", "tasks:read"],
      }),
    ).toThrow(/Session contract violation/);
  });

  it("maps RFC 9457 responses to a typed problem error", async () => {
    const { fetcher } = captureRequests(
      () =>
        new Response(
          JSON.stringify({
            type: "https://errors.example/scope-denied",
            title: "Scope denied",
            status: 403,
            detail: "Missing tasks:reconcile",
            requestId: "req-403",
          }),
          {
            status: 403,
            headers: {
              "content-type": "application/problem+json",
            },
          },
        ),
    );
    const client = new ArsApiClient(platformCaller, { fetcher });

    await expect(client.reconcileTask("task-shadow-42")).rejects.toMatchObject({
      problem: {
        title: "Scope denied",
        status: 403,
        requestId: "req-403",
      },
    });
  });

  it.each([
    {
      field: "summary object",
      value: { ...unknownTaskFixture, summary: { text: "unexpected" } },
    },
    {
      field: "requestId number",
      value: { ...unknownTaskFixture, requestId: 42 },
    },
    {
      field: "fractional revision",
      value: { ...unknownTaskFixture, revision: 1.5 },
    },
    {
      field: "negative revision",
      value: { ...unknownTaskFixture, revision: -1 },
    },
    {
      field: "invalid updatedAt",
      value: { ...unknownTaskFixture, updatedAt: "not-a-date" },
    },
    {
      field: "invalid calendar updatedAt",
      value: { ...unknownTaskFixture, updatedAt: "2026-02-30T12:00:00Z" },
    },
  ])("rejects a task with invalid $field", async ({ value }) => {
    const { fetcher } = captureRequests(
      () =>
        new Response(JSON.stringify(value), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    const client = new ArsApiClient(platformCaller, { fetcher });
    await expect(client.getTask("task-1")).rejects.toBeInstanceOf(ProblemDetailsError);
  });

  it("accepts valid optional task fields including zero revision", async () => {
    const value = {
      ...unknownTaskFixture,
      summary: "Awaiting reconciliation",
      requestId: "req-task-1",
      revision: 0,
    };
    const { fetcher } = captureRequests(
      () =>
        new Response(JSON.stringify(value), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    const client = new ArsApiClient(platformCaller, { fetcher });
    await expect(client.getTask("task-1")).resolves.toEqual(value);
  });

  const dateTimeCallsites = [
    {
      callsite: "Task.updatedAt",
      assert: (value: string) =>
        assertTaskView({ ...unknownTaskFixture, updatedAt: value }),
    },
    {
      callsite: "SecretReference.updatedAt",
      assert: (value: string) =>
        assertSecretReference({ ...secretFixture, updatedAt: value }),
    },
    {
      callsite: "ConnectionTestResult.checkedAt",
      assert: (value: string) =>
        assertConnectionTestResult({ ...connectionFixture, checkedAt: value }),
    },
  ] as const;

  const validLeapSeconds = [
    "1990-12-31T23:59:60Z",
    "1990-12-31t23:59:60.12345678901234567890z",
    "1991-01-01T00:59:60+01:00",
    "1991-01-01T13:59:60+14:00",
    "1990-12-31T22:59:60-01:00",
    "1990-12-31T11:59:60-12:00",
  ] as const;

  const invalidLeapSeconds = [
    "1990-12-31T12:00:60Z",
    "1990-12-31T23:58:60Z",
    "1990-12-31T23:59:60+00:01",
    "1990-12-31T23:59:60+01:00",
    "1991-01-01T00:00:60-00:01",
    "1991-01-01T23:59:60+14:00",
  ] as const;

  it.each(
    dateTimeCallsites.flatMap(({ callsite, assert }) =>
      validLeapSeconds.map((value) => ({ callsite, assert, value })),
    ),
  )("accepts $callsite leap second $value", ({ assert, value }) => {
    expect(() => assert(value)).not.toThrow();
  });

  it.each(
    dateTimeCallsites.flatMap(({ callsite, assert }) =>
      invalidLeapSeconds.map((value) => ({ callsite, assert, value })),
    ),
  )("rejects $callsite non-UTC-23:59:60 value $value", ({ assert, value }) => {
    expect(() => assert(value)).toThrow();
  });

  const frozenTaskStatuses: readonly TaskStatus[] = [
    "queued",
    "running",
    "input_required",
    "cancel_requested",
    "succeeded",
    "failed",
    "cancelled",
    "outcome_unknown",
  ];

  it.each(frozenTaskStatuses)(
    "accepts frozen task status %s for getTask and reconcileTask",
    async (status) => {
      const value = { ...unknownTaskFixture, status };
      const { fetcher, requests } = captureRequests(
        () =>
          new Response(JSON.stringify(value), {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      );
      const client = new ArsApiClient(platformCaller, { fetcher });

      await expect(client.getTask("task-1")).resolves.toEqual(value);
      await expect(client.reconcileTask("task-1")).resolves.toEqual(value);
      expect(requests).toHaveLength(2);
    },
  );

  it("marks native secret PUT AbortError as outcome unknown", async () => {
    const fetcher = vi.fn(async () => {
      throw new DOMException("The operation was aborted.", "AbortError");
    }) as typeof fetch;
    const client = new ArsApiClient(platformCaller, { fetcher });

    const error = await client
      .writeSecret(secretFixture.reference, "write-only-value")
      .catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(ApiTransportError);
    expect((error as ApiTransportError).outcomeUnknown).toBe(true);
    expect((error as Error).message).toBe(
      "请求结果未知。请先对账，不要重试写操作。",
    );
  });

  it("marks secret PUT transport failure as outcome unknown", async () => {
    const fetcher = vi.fn(async () => {
      throw new TypeError("connection dropped");
    }) as typeof fetch;
    const client = new ArsApiClient(platformCaller, { fetcher });

    const error = await client
      .writeSecret(secretFixture.reference, "write-only-value")
      .catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(ApiTransportError);
    expect((error as ApiTransportError).outcomeUnknown).toBe(true);
  });

  it("marks connection probe transport failure as a safe retry, not unknown", async () => {
    const fetcher = vi.fn(async () => {
      throw new TypeError("connection dropped");
    }) as typeof fetch;
    const client = new ArsApiClient(platformCaller, { fetcher });

    const error = await client
      .testSecretConnection(secretFixture.reference)
      .catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(ApiTransportError);
    expect((error as ApiTransportError).outcomeUnknown).toBe(false);
    expect((error as Error).message).toBe(
      "连接测试未完成；未修改 secret 引用，可以重新测试。",
    );
  });
});

describe("scope and response safety", () => {
  it("derives scope only from the supplied server-session caller", () => {
    const scope = requestScopeForCaller(docsCaller);
    expect(scope).toEqual({
      callerId: "caller-docs",
      tenantId: "tenant-lab",
      scopes: ["tasks:read"],
      source: "server-session",
    });
  });

  it("rejects a secret write response that contains plaintext material", () => {
    expect(() => {
      assertSecretReference({
        ...secretFixture,
        value: "must-never-return",
      });
    }).toThrow(/Secret write contract violation/);
  });

  it("rejects secret write response fields outside the metadata allow-list", () => {
    expect(() => {
      assertSecretReference({
        ...secretFixture,
        secretValue: "must-never-return",
      });
    }).toThrow(/Secret response contract violation/);
  });

  it.each([
    { field: "empty reference", value: { ...secretFixture, reference: "" } },
    { field: "whitespace reference", value: { ...secretFixture, reference: "  " } },
    { field: "zero revision", value: { ...secretFixture, revision: 0 } },
    { field: "fractional revision", value: { ...secretFixture, revision: 1.5 } },
    {
      field: "infinite revision",
      value: { ...secretFixture, revision: Number.POSITIVE_INFINITY },
    },
    { field: "NaN revision", value: { ...secretFixture, revision: Number.NaN } },
    { field: "invalid updatedAt", value: { ...secretFixture, updatedAt: "not-a-date" } },
    {
      field: "invalid calendar date",
      value: { ...secretFixture, updatedAt: "2026-02-30T12:00:00Z" },
    },
  ])("rejects secret metadata with $field", ({ value }) => {
    expect(() => assertSecretReference(value)).toThrow(
      /Secret response contract violation/,
    );
  });

  it("accepts only allow-listed redacted connection results", () => {
    expect(() => {
      assertConnectionTestResult(connectionFixture);
    }).not.toThrow();
    expect(() => {
      assertConnectionTestResult({
        ...connectionFixture,
        redacted: false,
        raw: "provider-token",
      });
    }).toThrow(/Connection test contract violation/);
  });

  it("accepts provider identifiers allowed by the checked-in OpenAPI contract", () => {
    expect(() =>
      assertConnectionTestResult({
        ...connectionFixture,
        provider: "provider-".padEnd(81, "x"),
      }),
    ).not.toThrow();
  });

  it.each([
    "2026-11-23t15:21:00z",
    "2026-12-31T23:59:60Z",
    "2026-11-23T15:21:00.12345678901234567890Z",
    "2026-11-23T15:21:00.12345678901234567890+08:00",
  ])("accepts RFC 3339 checkedAt value %s", (checkedAt) => {
    expect(() =>
      assertConnectionTestResult({ ...connectionFixture, checkedAt }),
    ).not.toThrow();
  });

  it.each([
    { field: "missing checkedAt", value: { ...connectionFixture, checkedAt: undefined } },
    { field: "empty checkedAt", value: { ...connectionFixture, checkedAt: "" } },
    { field: "invalid checkedAt", value: { ...connectionFixture, checkedAt: "not-a-date" } },
    { field: "date only", value: { ...connectionFixture, checkedAt: "2026-11-23" } },
    { field: "missing timezone", value: { ...connectionFixture, checkedAt: "2026-11-23T15:21:00" } },
    { field: "24 hour", value: { ...connectionFixture, checkedAt: "2026-11-23T24:00:00Z" } },
    { field: "wrong checkedAt type", value: { ...connectionFixture, checkedAt: 42 } },
    {
      field: "invalid calendar checkedAt",
      value: { ...connectionFixture, checkedAt: "2026-02-30T12:00:00Z" },
    },
  ])("rejects connection test result with $field", ({ value }) => {
    expect(() => assertConnectionTestResult(value)).toThrow(
      /Connection test contract violation/,
    );
  });

  it("classifies invalid checkedAt from a successful probe as a contract problem", async () => {
    const { fetcher } = captureRequests(
      () =>
        new Response(
          JSON.stringify({ ...connectionFixture, checkedAt: "not-a-date" }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          },
        ),
    );
    const client = new ArsApiClient(platformCaller, { fetcher });

    await expect(
      client.testSecretConnection(secretFixture.reference),
    ).rejects.toBeInstanceOf(ProblemDetailsError);
  });

  it("classifies an invalid successful secret payload as an unknown contract problem", async () => {
    const { fetcher } = captureRequests(
      () =>
        new Response(JSON.stringify({ ...secretFixture, revision: 0 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    const client = new ArsApiClient(platformCaller, { fetcher });

    const error = await client
      .writeSecret(secretFixture.reference, "write-only-value")
      .catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(ProblemDetailsError);
    expect((error as ProblemDetailsError).outcomeUnknown).toBe(true);
  });

  it("classifies an empty successful secret response as unknown", async () => {
    const { fetcher } = captureRequests(() => new Response(null, { status: 204 }));
    const client = new ArsApiClient(platformCaller, { fetcher });

    const error = await client
      .writeSecret(secretFixture.reference, "write-only-value")
      .catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(ProblemDetailsError);
    expect((error as ProblemDetailsError).outcomeUnknown).toBe(true);
  });

  it("keeps definite secret write errors outside the unknown path", async () => {
    const { fetcher } = captureRequests(
      () =>
        new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Forbidden",
            status: 403,
          }),
          {
            status: 403,
            headers: { "content-type": "application/problem+json" },
          },
        ),
    );
    const client = new ArsApiClient(platformCaller, { fetcher });

    const error = await client
      .writeSecret(secretFixture.reference, "write-only-value")
      .catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(ProblemDetailsError);
    expect((error as ProblemDetailsError).outcomeUnknown).toBe(false);
  });

  it("classifies a secret write 5xx as an unknown outcome", async () => {
    const { fetcher } = captureRequests(
      () => new Response("gateway timeout", { status: 504 }),
    );
    const client = new ArsApiClient(platformCaller, { fetcher });
    const error = await client
      .writeSecret(secretFixture.reference, "write-only-value")
      .catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(ApiTransportError);
    expect((error as ApiTransportError).outcomeUnknown).toBe(true);
    expect((error as Error).message).toBe(
      "secret 写入结果未知。请先对账，不要重试写操作。",
    );
  });

  it("classifies a malformed successful session as a contract problem", async () => {
    const { fetcher } = captureRequests(
      () =>
        new Response(
          JSON.stringify({ ...sessionFixture, activeCallerId: "not-authorized" }),
          {
            status: 200,
            headers: { "content-type": "application/json" },
          },
        ),
    );

    await expect(loadBffSession({ fetcher })).rejects.toBeInstanceOf(
      ProblemDetailsError,
    );
  });

  it("keeps ProblemDetails errors distinguishable from unknown outcomes", async () => {
    const { fetcher } = captureRequests(
      () =>
        new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Conflict",
            status: 409,
          }),
          {
            status: 409,
            headers: { "content-type": "application/problem+json" },
          },
        ),
    );
    const client = new ArsApiClient(platformCaller, { fetcher });
    await expect(client.reconcileTask("task-1")).rejects.toBeInstanceOf(
      ProblemDetailsError,
    );
  });
});
