import { createRoot } from "react-dom/client";
import type { CommonApi, SecretReference, TaskView } from "../../src/api/types";
import App from "../../src/app/App";
import type { AppServices } from "../../src/app/services";
import { demoFixture, sessionFixture } from "./fixtures";

let task: TaskView = demoFixture.task;

function createFixtureApi(callerId: string): CommonApi {
  const caller = sessionFixture.callers.find(
    (candidate) => candidate.callerId === callerId,
  );
  if (!caller) {
    throw new Error("fixture caller missing");
  }

  return {
    scope: Object.freeze({
      callerId,
      tenantId: caller.tenantId,
      scopes: Object.freeze([...caller.scopes]),
      source: "server-session",
    }),
    async getTask(): Promise<TaskView> {
      return task;
    },
    async reconcileTask(): Promise<TaskView> {
      task = {
        ...task,
        status: "running",
        summary: "对账请求已受理，正在读取 provider 权威结果。",
        revision: task.revision ? task.revision + 1 : 1,
      };
      return task;
    },
    async writeSecret(): Promise<SecretReference> {
      return {
        reference: demoFixture.secretReference.reference,
        updatedAt: "2026-11-23T15:22:00Z",
        revision: demoFixture.secretReference.revision + 1,
      };
    },
    async testSecretConnection() {
      return demoFixture.connectionTest;
    },
  };
}

const services: AppServices = {
  async loadSession() {
    return sessionFixture;
  },
  createApi(caller) {
    return createFixtureApi(caller.callerId);
  },
};

const root = document.getElementById("root");
if (!root) {
  throw new Error("Missing harness root");
}

createRoot(root).render(<App services={services} demo={demoFixture} />);
