import type { components } from "./schema";
import { ProblemDetailsError } from "./problem";

export type UiSessionContext = components["schemas"]["UiSessionContext"];
export type CallerAccess = components["schemas"]["CallerAccess"];
export type ProblemDetails = components["schemas"]["ProblemDetails"];
export type TaskView = components["schemas"]["TaskView"];
export type TaskStatus = TaskView["status"];
export type SecretReference = components["schemas"]["SecretReference"];
export type ConnectionTestResult = components["schemas"]["ConnectionTestResult"];

function contractViolation(title: string, detail: string): ProblemDetailsError {
  return new ProblemDetailsError({
    type: "urn:ars:client-error:contract-violation",
    title,
    status: 502,
    detail,
  });
}

export interface RequestScope {
  readonly callerId: string;
  readonly tenantId: string;
  readonly scopes: readonly string[];
  readonly source: "server-session";
}

export interface CommonApi {
  readonly scope: RequestScope;
  getTask(taskId: string, signal?: AbortSignal): Promise<TaskView>;
  reconcileTask(
    taskId: string,
    signal?: AbortSignal,
  ): Promise<TaskView>;
  writeSecret(
    reference: string,
    value: string,
    signal?: AbortSignal,
  ): Promise<SecretReference>;
  testSecretConnection(
    reference: string,
    signal?: AbortSignal,
  ): Promise<ConnectionTestResult>;
}

const sensitiveKey =
  /(?:^|_)(?:value|password|passwd|token|secret|credential|api_?key)(?:$|_)/i;

function findSensitiveKey(value: unknown, depth = 0): string | null {
  if (depth > 6 || value === null || typeof value !== "object") {
    return null;
  }

  for (const [key, child] of Object.entries(value)) {
    if (sensitiveKey.test(key)) {
      return key;
    }
    const nested = findSensitiveKey(child, depth + 1);
    if (nested) {
      return nested;
    }
  }
  return null;
}

function assertNoSecretMaterial(value: unknown, label: string): void {
  const key = findSensitiveKey(value);
  if (key) {
    throw contractViolation(
      label + " contract violation",
      label + " response contained forbidden secret material field: " + key,
    );
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function assertSessionContext(
  value: unknown,
): asserts value is UiSessionContext {
  if (
    !isRecord(value) ||
    !isRecord(value.actor) ||
    typeof value.actor.id !== "string" ||
    typeof value.actor.displayName !== "string" ||
    typeof value.tenantId !== "string" ||
    typeof value.activeCallerId !== "string" ||
    !Array.isArray(value.callers) ||
    value.callers.length === 0
  ) {
    throw contractViolation(
      "Session contract violation",
      "BFF session did not provide an authorized caller context",
    );
  }

  const ids = new Set<string>();
  for (const caller of value.callers) {
    if (
      !isRecord(caller) ||
      typeof caller.callerId !== "string" ||
      caller.callerId.length === 0 ||
      typeof caller.displayName !== "string" ||
      caller.displayName.length === 0 ||
      typeof caller.tenantId !== "string" ||
      caller.tenantId.length === 0 ||
      !Array.isArray(caller.scopes) ||
      !caller.scopes.every(
        (scope) => typeof scope === "string" && scope.length > 0,
      ) ||
      new Set(caller.scopes).size !== caller.scopes.length
    ) {
      throw contractViolation(
        "Session contract violation",
        "BFF session contained an invalid caller access entry",
      );
    }
    if (ids.has(caller.callerId)) {
      throw contractViolation(
        "Session contract violation",
        "BFF session contained duplicate caller access",
      );
    }
    ids.add(caller.callerId);
  }

  if (!ids.has(value.activeCallerId)) {
    throw contractViolation(
      "Session contract violation",
      "BFF session active caller was not authorized",
    );
  }
}

export function requestScopeForCaller(caller: CallerAccess): RequestScope {
  if (
    caller.scopes.some((scope) => scope.length === 0) ||
    new Set(caller.scopes).size !== caller.scopes.length
  ) {
    throw contractViolation(
      "Session contract violation",
      "Caller access scopes must be non-empty and unique",
    );
  }
  return Object.freeze({
    callerId: caller.callerId,
    tenantId: caller.tenantId,
    scopes: Object.freeze([...caller.scopes]),
    source: "server-session",
  });
}

export function assertTaskView(value: unknown): asserts value is TaskView {
  const statuses: readonly string[] = [
    "queued",
    "running",
    "input_required",
    "cancel_requested",
    "succeeded",
    "failed",
    "cancelled",
    "outcome_unknown",
  ];
  if (
    !isRecord(value) ||
    typeof value.id !== "string" ||
    typeof value.status !== "string" ||
    !statuses.includes(value.status) ||
    typeof value.updatedAt !== "string" ||
    !isValidDateTime(value.updatedAt) ||
    (value.summary !== undefined && typeof value.summary !== "string") ||
    (value.requestId !== undefined && typeof value.requestId !== "string") ||
    (value.revision !== undefined &&
      (typeof value.revision !== "number" ||
        !Number.isSafeInteger(value.revision) ||
        value.revision < 0))
  ) {
    throw contractViolation(
      "Task response contract violation",
      "Task response did not match the supported task contract",
    );
  }
}

const rfc3339DateTime =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|([+-])(\d{2}):(\d{2}))$/;

function isLeapYear(year: number): boolean {
  return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
}

function daysInMonth(year: number, month: number): number {
  if (month === 2) {
    return isLeapYear(year) ? 29 : 28;
  }
  return [4, 6, 9, 11].includes(month) ? 30 : 31;
}

function isValidDateTime(value: string): boolean {
  const match = rfc3339DateTime.exec(value);
  if (!match) {
    return false;
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const offsetHour = match[8] === undefined ? 0 : Number(match[8]);
  const offsetMinute = match[9] === undefined ? 0 : Number(match[9]);
  const offsetSign = match[7] === "-" ? -1 : 1;
  const utcMinuteOfDay =
    (hour * 60 +
      minute -
      offsetSign * (offsetHour * 60 + offsetMinute) +
      24 * 60) %
    (24 * 60);

  return (
    month >= 1 &&
    month <= 12 &&
    day >= 1 &&
    day <= daysInMonth(year, month) &&
    hour <= 23 &&
    minute <= 59 &&
    second <= 60 &&
    (second !== 60 || utcMinuteOfDay === 23 * 60 + 59) &&
    offsetHour <= 23 &&
    offsetMinute <= 59
  );
}

export function assertSecretReference(
  value: unknown,
): asserts value is SecretReference {
  assertNoSecretMaterial(value, "Secret write");
  if (!isRecord(value)) {
    throw contractViolation(
      "Secret response contract violation",
      "Secret write response was not an object",
    );
  }

  const allowedKeys = new Set(["reference", "updatedAt", "revision"]);
  if (Object.keys(value).some((key) => !allowedKeys.has(key))) {
    throw contractViolation(
      "Secret response contract violation",
      "Secret write response contained non-allow-listed fields",
    );
  }

  if (
    typeof value.reference !== "string" ||
    value.reference.trim().length === 0 ||
    typeof value.updatedAt !== "string" ||
    !isValidDateTime(value.updatedAt) ||
    typeof value.revision !== "number" ||
    !Number.isSafeInteger(value.revision) ||
    value.revision < 1
  ) {
    throw contractViolation(
      "Secret response contract violation",
      "Secret write response did not return reference metadata",
    );
  }
}

export function assertConnectionTestResult(
  value: unknown,
): asserts value is ConnectionTestResult {
  assertNoSecretMaterial(value, "Connection test");
  if (!isRecord(value)) {
    throw contractViolation(
      "Connection test contract violation",
      "Connection test response was not an object",
    );
  }

  const allowedKeys = new Set([
    "redacted",
    "outcome",
    "provider",
    "checkedAt",
    "requestId",
  ]);
  if (Object.keys(value).some((key) => !allowedKeys.has(key))) {
    throw contractViolation(
      "Connection test contract violation",
      "Connection test response contained non-allow-listed fields",
    );
  }

  const outcomes = new Set([
    "succeeded",
    "authentication_failed",
    "unreachable",
    "scope_rejected",
  ]);
  if (
    value.redacted !== true ||
    typeof value.outcome !== "string" ||
    !outcomes.has(value.outcome) ||
    typeof value.provider !== "string" ||
    value.provider.length === 0 ||
    typeof value.checkedAt !== "string" ||
    !isValidDateTime(value.checkedAt) ||
    typeof value.requestId !== "string" ||
    value.requestId.length === 0
  ) {
    throw contractViolation(
      "Connection test contract violation",
      "Connection test response was not allow-listed and redacted",
    );
  }
}
