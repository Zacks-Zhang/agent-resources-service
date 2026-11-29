import type {
  CallerAccess,
  ConnectionTestResult,
  ProblemDetails,
  SecretReference,
  TaskView,
  UiSessionContext,
} from "../../src/api/types";
import type { U01DemoData } from "../../src/app/services";

export const platformCaller: CallerAccess = {
  callerId: "caller-platform-ops",
  displayName: "Platform Operations",
  tenantId: "tenant-lab",
  scopes: ["tasks:read", "tasks:reconcile", "secrets:write", "audit:read"],
};

export const docsCaller: CallerAccess = {
  callerId: "caller-docs",
  displayName: "Docs Operations",
  tenantId: "tenant-lab",
  scopes: ["tasks:read"],
};

export const sessionFixture: UiSessionContext = {
  actor: {
    id: "actor-fixture-qa",
    displayName: "Lin QA",
  },
  tenantId: "tenant-lab",
  activeCallerId: platformCaller.callerId,
  callers: [platformCaller, docsCaller],
};

export const unknownTaskFixture: TaskView = {
  id: "task-shadow-42",
  status: "outcome_unknown",
  summary: "provider 是否已提交无法确认；保留原请求证据等待对账。",
  updatedAt: "2026-11-23T15:20:00Z",
  requestId: "req-fixture-42",
  revision: 7,
};

export const problemFixture: ProblemDetails = {
  type: "https://errors.agent-resources.example/scope-denied",
  title: "当前 caller 无权执行此操作",
  status: 403,
  detail: "请求 scope 缺少 secrets:write。",
  instance: "/api/v1/secrets/secret://lab/provider",
  code: "caller_scope_denied",
  requestId: "req-fixture-403",
};

export const secretFixture: SecretReference = {
  reference: "secret://tenant-lab/provider/key",
  updatedAt: "2026-11-23T15:12:00Z",
  revision: 4,
};

export const connectionFixture: ConnectionTestResult = {
  redacted: true,
  outcome: "succeeded",
  provider: "fixture-provider",
  checkedAt: "2026-11-23T15:21:00Z",
  requestId: "req-fixture-probe",
};

export const demoFixture: U01DemoData = {
  problem: problemFixture,
  task: unknownTaskFixture,
  secretReference: secretFixture,
  connectionTest: connectionFixture,
};
