import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ApiTransportError, ProblemDetailsError } from "../../src/api/problem";
import type {
  CommonApi,
  ConnectionTestResult,
  SecretReference,
  TaskView,
} from "../../src/api/types";
import { assertConnectionTestResult } from "../../src/api/types";
import App from "../../src/app/App";
import type { AppServices } from "../../src/app/services";
import { PermissionNotice } from "../../src/components/PermissionNotice";
import { ProblemPanel } from "../../src/components/ProblemPanel";
import { SecretReferenceCard } from "../../src/components/SecretReferenceCard";
import { TaskStatusCard } from "../../src/components/TaskStatusCard";
import {
  connectionFixture,
  demoFixture,
  docsCaller,
  platformCaller,
  problemFixture,
  secretFixture,
  sessionFixture,
  unknownTaskFixture,
} from "./fixtures";

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

function fixtureApi(callerId: string): CommonApi {
  const caller =
    sessionFixture.callers.find((item) => item.callerId === callerId) ??
    platformCaller;
  return {
    scope: {
      callerId: caller.callerId,
      tenantId: caller.tenantId,
      scopes: caller.scopes,
      source: "server-session",
    },
    async getTask() {
      return unknownTaskFixture;
    },
    async reconcileTask(): Promise<TaskView> {
      return { ...unknownTaskFixture, status: "running", revision: 8 };
    },
    async writeSecret(): Promise<SecretReference> {
      return {
        ...secretFixture,
        reference: "secret://tenant-lab/provider/new",
        revision: 5,
      };
    },
    async testSecretConnection() {
      return {
        redacted: true as const,
        outcome: "succeeded" as const,
        provider: "fixture-provider",
        checkedAt: "2026-11-23T15:21:00Z",
        requestId: "req-fixture-probe",
      };
    },
  };
}

function services(loadSession = async () => sessionFixture): AppServices {
  return {
    loadSession,
    createApi(caller) {
      return fixtureApi(caller.callerId);
    },
  };
}

describe("application identity boundary", () => {
  it("shows the Foundation/BFF boundary when a browser session cannot be verified", async () => {
    render(
      <App
        services={services(async () => {
          throw new ApiTransportError(false, new Error("offline"));
        })}
      />,
    );
    expect(
      await screen.findByRole("heading", { name: "身份检查未完成" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/不创建本地身份.*postMessage/),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("身份检查失败").closest("main")).toHaveClass(
      "app-shell",
      "standalone-failure",
    );
  });

  it("keeps the loading boundary inside the scoped app shell", () => {
    render(<App services={services(() => new Promise(() => undefined))} />);
    expect(screen.getByLabelText("正在验证身份")).toHaveClass(
      "app-shell",
      "app-loading",
    );
  });

  it("switches only among server-provided callers and rebuilds scope", async () => {
    const user = userEvent.setup();
    render(<App services={services()} />);
    expect(
      await screen.findByText(platformCaller.callerId),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("combobox", { name: "当前 caller" }));
    await user.click(await screen.findByText(docsCaller.displayName));

    expect(
      await screen.findByRole("heading", {
        name: docsCaller.callerId,
        level: 3,
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("Secret 写入 不可用")).toBeInTheDocument();
  });

  it("completes a second sequential task query without a timeout", async () => {
    const user = userEvent.setup();
    let request = 0;
    const queryServices: AppServices = {
      loadSession: async () => sessionFixture,
      createApi(caller) {
        const api = fixtureApi(caller.callerId);
        return {
          ...api,
          getTask: async () => {
            request += 1;
            return request === 1
              ? unknownTaskFixture
              : { ...unknownTaskFixture, status: "running", summary: "second query result" };
          },
        };
      },
    };
    render(<App services={queryServices} />);
    await screen.findByRole("heading", {
      name: platformCaller.callerId,
      level: 3,
    });
    await user.type(screen.getByLabelText("任务 ID"), "task-shadow-42");

    await user.click(screen.getByRole("button", { name: /查\s*询/ }));
    expect(await screen.findByText("结果未知")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /查\s*询/ }));
    expect(await screen.findByText("运行中")).toBeInTheDocument();
    expect(screen.getByText("second query result")).toBeInTheDocument();
    expect(request).toBe(2);
  });

  it("discards a task response issued by the previous caller", async () => {
    const user = userEvent.setup();
    const pending = deferred<TaskView>();
    const delayedServices: AppServices = {
      loadSession: async () => sessionFixture,
      createApi(caller) {
        const api = fixtureApi(caller.callerId);
        return {
          ...api,
          getTask: () => pending.promise,
        };
      },
    };
    render(<App services={delayedServices} />);
    await screen.findByRole("heading", {
      name: platformCaller.callerId,
      level: 3,
    });

    await user.type(screen.getByLabelText("任务 ID"), "task-old-caller");
    await user.click(screen.getByRole("button", { name: /查\s*询/ }));
    await user.click(screen.getByRole("combobox", { name: "当前 caller" }));
    await user.click(screen.getByText(docsCaller.displayName));

    await act(async () => {
      pending.resolve({ ...unknownTaskFixture, id: "task-old-caller" });
      await pending.promise;
    });

    expect(screen.queryByText("task-old-caller")).not.toBeInTheDocument();
    expect(screen.getByText("尚未选择任务")).toBeInTheDocument();
  });

  it("discards reconciliation results issued by the previous caller", async () => {
    const user = userEvent.setup();
    const pending = deferred<TaskView>();
    const delayedServices: AppServices = {
      loadSession: async () => sessionFixture,
      createApi(caller) {
        const api = fixtureApi(caller.callerId);
        return {
          ...api,
          reconcileTask: () => pending.promise,
        };
      },
    };
    render(<App services={delayedServices} demo={demoFixture} />);
    await screen.findByRole("heading", {
      name: platformCaller.callerId,
      level: 3,
    });

    await user.click(screen.getByRole("button", { name: "开始对账" }));
    await user.click(screen.getByRole("combobox", { name: "当前 caller" }));
    await user.click(screen.getByText(docsCaller.displayName));

    await act(async () => {
      pending.resolve({ ...unknownTaskFixture, status: "running" });
      await pending.promise;
    });

    expect(screen.queryByText("运行中")).not.toBeInTheDocument();
    expect(screen.getByText("尚未选择任务")).toBeInTheDocument();
  });
});

describe("shared authorization and problem components", () => {
  it("states that hiding controls is not the authorization boundary", () => {
    render(
      <PermissionNotice
        actionLabel="发布"
        requiredScope="plugins:publish"
        scopes={["plugins:read"]}
      />,
    );
    expect(screen.getByText("发布 不可用")).toBeInTheDocument();
    expect(
      screen.getByText(/界面隐藏或禁用不是安全边界/),
    ).toBeInTheDocument();
  });

  it("renders missing optional RFC 9457 fields without crashing", () => {
    render(
      <ProblemPanel
        problem={{
          ...problemFixture,
          detail: undefined,
          instance: undefined,
          code: undefined,
          requestId: undefined,
        }}
      />,
    );
    expect(screen.getByText("当前 caller 无权执行此操作")).toBeInTheDocument();
    expect(screen.getAllByText("未提供")).toHaveLength(3);
  });
});

describe("task unknown outcome", () => {
  it("uses a dedicated state and reconciliation action without automatic replay", async () => {
    const user = userEvent.setup();
    const reconcile = vi.fn();
    render(
      <TaskStatusCard task={unknownTaskFixture} onReconcile={reconcile} />,
    );
    expect(screen.getByText("结果未知")).toBeInTheDocument();
    expect(screen.getByText(/不自动重试原始操作/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "开始对账" }));
    expect(reconcile).toHaveBeenCalledOnce();
  });
});

describe("frozen task status vocabulary", () => {
  const statusCases = [
    { status: "queued", label: "排队中" },
    { status: "running", label: "运行中" },
    { status: "input_required", label: "需要输入" },
    { status: "cancel_requested", label: "取消已请求" },
    { status: "succeeded", label: "已完成" },
    { status: "failed", label: "已失败" },
    { status: "cancelled", label: "已取消" },
    { status: "outcome_unknown", label: "结果未知" },
  ] as const satisfies ReadonlyArray<{
    status: TaskView["status"];
    label: string;
  }>;

  it.each(statusCases)("renders $status as $label", ({ status, label }) => {
    render(
      <TaskStatusCard task={{ ...unknownTaskFixture, status }} />,
    );
    expect(screen.getByText(label, { exact: true })).toBeInTheDocument();
  });

  it("rejects duplicate scopes before rendering caller controls", async () => {
    const duplicateSession = structuredClone(sessionFixture);
    duplicateSession.callers[0]!.scopes = ["tasks:read", "tasks:read"];
    render(<App services={services(async () => duplicateSession)} />);

    expect(await screen.findByLabelText("RFC 9457 错误")).toBeInTheDocument();
    expect(screen.getByText("Session contract violation")).toBeInTheDocument();
    expect(screen.queryByText("Platform Operations")).not.toBeInTheDocument();
  });
});

describe("write-only secret and redacted probe", () => {
  it("does not submit without a concrete secret reference", () => {
    render(
      <SecretReferenceCard canWrite onWrite={async () => secretFixture} />,
    );
    expect(screen.getByRole("button", { name: /写入新值/ })).toBeDisabled();
    expect(
      screen.getByText("请先选择已有 secret reference；U01 不创建占位引用。"),
    ).toBeInTheDocument();
  });

  it("does not start a secret write while a connection test is pending", async () => {
    const user = userEvent.setup();
    const pending = deferred<ConnectionTestResult>();
    const onWrite = vi.fn(async () => secretFixture);
    render(
      <SecretReferenceCard
        initialReference={secretFixture}
        canWrite
        onWrite={onWrite}
        onTestConnection={() => pending.promise}
      />,
    );
    await user.click(screen.getByRole("button", { name: /写入新值/ }));
    const secretInput = screen.getByLabelText("新 secret 值");
    await user.type(secretInput, "blocked-during-probe");
    await user.click(screen.getByRole("button", { name: /测试连接/ }));
    const saveButton = screen.getByRole("button", { name: "保存引用" });
    expect(saveButton).toBeDisabled();
    fireEvent.submit(secretInput.closest("form") as HTMLFormElement);
    expect(onWrite).not.toHaveBeenCalled();

    await act(async () => {
      pending.resolve({
        redacted: true,
        outcome: "succeeded",
        provider: "fixture-provider",
        checkedAt: "2026-11-23T15:21:00Z",
        requestId: "req-probe",
      });
      await pending.promise;
    });
    expect(screen.getByRole("button", { name: /写入新值/ })).toBeEnabled();
  });

  it("clears the submitted value and returns only reference metadata", async () => {
    const user = userEvent.setup();
    const onWrite = vi.fn(async () => ({
      ...secretFixture,
      reference: "secret://tenant-lab/provider/new",
      revision: 5,
      updatedAt: "2026-11-23T15:22:00Z",
    }));
    render(
      <SecretReferenceCard
        initialReference={secretFixture}
        canWrite
        onWrite={onWrite}
      />,
    );
    await user.click(screen.getByRole("button", { name: /写入新值/ }));
    const input = screen.getByLabelText("新 secret 值");
    await user.type(input, "plaintext-never-render");
    await user.click(screen.getByRole("button", { name: "保存引用" }));

    await waitFor(() => {
      expect(screen.queryByLabelText("新 secret 值")).not.toBeInTheDocument();
    });
    expect(onWrite).toHaveBeenCalledWith("plaintext-never-render");
    expect(
      screen.getByText("secret://tenant-lab/provider/new"),
    ).toBeInTheDocument();
    expect(screen.queryByText("plaintext-never-render")).not.toBeInTheDocument();
  });

  it("clears the password DOM before a delayed write succeeds", async () => {
    const user = userEvent.setup();
    const pending = deferred<SecretReference>();
    const secret = "pending-secret-never-render";
    render(
      <SecretReferenceCard
        initialReference={secretFixture}
        canWrite
        onWrite={() => pending.promise}
      />,
    );
    await user.click(screen.getByRole("button", { name: /写入新值/ }));
    await user.type(screen.getByLabelText("新 secret 值"), secret);
    await user.click(screen.getByRole("button", { name: "保存引用" }));

    const input = screen.getByLabelText("新 secret 值") as HTMLInputElement;
    expect(input.value).toBe("");
    expect(document.body.textContent).not.toContain(secret);
    expect(
      [...document.querySelectorAll("input")].some(
        (candidate) => candidate.value === secret,
      ),
    ).toBe(false);

    await act(async () => {
      pending.resolve({
        ...secretFixture,
        reference: "secret://tenant-lab/provider/success",
        revision: 5,
      });
      await pending.promise;
    });
    expect(screen.queryByLabelText("新 secret 值")).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain(secret);
  });

  it("does not restore the password after a delayed write fails", async () => {
    const user = userEvent.setup();
    const pending = deferred<SecretReference>();
    const secret = "failed-secret-never-render";
    render(
      <SecretReferenceCard
        initialReference={secretFixture}
        canWrite
        onWrite={() => pending.promise}
      />,
    );
    await user.click(screen.getByRole("button", { name: /写入新值/ }));
    await user.type(screen.getByLabelText("新 secret 值"), secret);
    await user.click(screen.getByRole("button", { name: "保存引用" }));
    expect(
      (screen.getByLabelText("新 secret 值") as HTMLInputElement).value,
    ).toBe("");

    await act(async () => {
      pending.reject(new Error("delayed failure"));
      await pending.promise.catch(() => undefined);
    });
    expect(
      (screen.getByLabelText("新 secret 值") as HTMLInputElement).value,
    ).toBe("");
    expect(document.body.textContent).not.toContain(secret);
    expect(screen.getByText("delayed failure")).toBeInTheDocument();
  });

  it("locks caller switching until a delayed secret write succeeds", async () => {
    const user = userEvent.setup();
    const pending = deferred<SecretReference>();
    const writeSecret = vi.fn(() => pending.promise);
    const delayedServices: AppServices = {
      loadSession: async () => sessionFixture,
      createApi(caller) {
        const api = fixtureApi(caller.callerId);
        return {
          ...api,
          writeSecret,
        };
      },
    };
    render(<App services={delayedServices} demo={demoFixture} />);
    await screen.findByRole("heading", {
      name: platformCaller.callerId,
      level: 3,
    });

    await user.click(screen.getByRole("button", { name: /测试连接/ }));
    expect(
      await screen.findByText("连接成功（结果已脱敏）"),
    ).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /写入新值/ }));
    await user.type(screen.getByLabelText("新 secret 值"), "write-pending-value");
    await user.click(screen.getByRole("button", { name: "保存引用" }));

    expect(
      screen.getByRole("combobox", { name: "当前 caller" }),
    ).toBeDisabled();
    const secretInput = screen.getByLabelText(
      "新 secret 值",
    ) as HTMLInputElement;
    expect(secretInput).toBeDisabled();
    expect(
      screen.queryByText("连接成功（结果已脱敏）"),
    ).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /测试连接/ })).toBeDisabled();
    fireEvent.submit(secretInput.closest("form") as HTMLFormElement);
    expect(writeSecret).toHaveBeenCalledOnce();
    expect(
      screen.getByText("凭据写入进行中；完成后才能切换 caller。"),
    ).toBeInTheDocument();

    await act(async () => {
      pending.resolve({
        ...secretFixture,
        reference: "secret://tenant-lab/provider/completed",
        revision: 6,
      });
      await pending.promise;
    });

    expect(
      screen.getByText("secret://tenant-lab/provider/completed"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("凭据写入进行中；完成后才能切换 caller。"),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole("combobox", { name: "当前 caller" }),
    ).toBeEnabled();

  });

  it("keeps an unknown secret outcome visible and unlocks caller switching", async () => {
    const user = userEvent.setup();
    const pending = deferred<SecretReference>();
    const delayedServices: AppServices = {
      loadSession: async () => sessionFixture,
      createApi(caller) {
        const api = fixtureApi(caller.callerId);
        return {
          ...api,
          writeSecret: () => pending.promise,
        };
      },
    };
    render(<App services={delayedServices} demo={demoFixture} />);
    await screen.findByRole("heading", {
      name: platformCaller.callerId,
      level: 3,
    });

    await user.click(screen.getByRole("button", { name: /写入新值/ }));
    await user.type(screen.getByLabelText("新 secret 值"), "unknown-write-value");
    await user.click(screen.getByRole("button", { name: "保存引用" }));
    expect(
      screen.getByRole("combobox", { name: "当前 caller" }),
    ).toBeDisabled();

    await act(async () => {
      pending.reject(new ApiTransportError(true, new Error("offline")));
      await pending.promise.catch(() => undefined);
    });

    expect(
      screen.getByText("请求结果未知。请先对账，不要重试写操作。"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("写入结果未知，已禁止再次提交。"),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /写入新值/ })).toBeDisabled();
    expect(screen.queryByLabelText("新 secret 值")).not.toBeInTheDocument();
    expect(
      screen.getByRole("combobox", { name: "当前 caller" }),
    ).toBeEnabled();

    await user.click(screen.getByRole("button", { name: /测试连接/ }));
    expect(
      await screen.findByText("连接成功（结果已脱敏）"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("请求结果未知。请先对账，不要重试写操作。"),
    ).toBeInTheDocument();
  });

  it("blocks retry when a successful secret response violates its contract", async () => {
    const user = userEvent.setup();
    const delayedServices: AppServices = {
      loadSession: async () => sessionFixture,
      createApi(caller) {
        const api = fixtureApi(caller.callerId);
        return {
          ...api,
          writeSecret: async () => {
            throw new ProblemDetailsError(problemFixture, true);
          },
        };
      },
    };
    render(<App services={delayedServices} demo={demoFixture} />);
    await screen.findByRole("heading", {
      name: platformCaller.callerId,
      level: 3,
    });

    await user.click(screen.getByRole("button", { name: /写入新值/ }));
    await user.type(screen.getByLabelText("新 secret 值"), "contract-drift-value");
    await user.click(screen.getByRole("button", { name: "保存引用" }));

    expect(
      await screen.findByText("写入结果未知，已禁止再次提交。"),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /写入新值/ })).toBeDisabled();
    expect(screen.queryByLabelText("新 secret 值")).not.toBeInTheDocument();
  });

  it("shows unknown feedback for a native secret PUT AbortError", async () => {
    const user = userEvent.setup();
    const delayedServices: AppServices = {
      loadSession: async () => sessionFixture,
      createApi(caller) {
        const api = fixtureApi(caller.callerId);
        return {
          ...api,
          writeSecret: async () => {
            throw new DOMException("The operation was aborted.", "AbortError");
          },
        };
      },
    };
    render(<App services={delayedServices} demo={demoFixture} />);
    await screen.findByRole("heading", {
      name: platformCaller.callerId,
      level: 3,
    });

    await user.click(screen.getByRole("button", { name: /写入新值/ }));
    await user.type(screen.getByLabelText("新 secret 值"), "native-abort-value");
    await user.click(screen.getByRole("button", { name: "保存引用" }));

    expect(
      await screen.findByText("请求结果未知。请先对账，不要重试写操作。"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("The operation was aborted."),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole("combobox", { name: "当前 caller" }),
    ).toBeEnabled();
  });

  it("shows only a redacted allow-listed connection outcome", async () => {
    const user = userEvent.setup();
    render(
      <SecretReferenceCard
        initialReference={secretFixture}
        canWrite
        onWrite={async () => secretFixture}
        onTestConnection={async () => ({
          redacted: true,
          outcome: "authentication_failed",
          provider: "fixture-provider",
          checkedAt: "2026-11-23T15:21:00Z",
          requestId: "req-probe",
        })}
      />,
    );
    await user.click(screen.getByRole("button", { name: /测试连接/ }));
    expect(
      await screen.findByText("认证失败；secret 内容未返回"),
    ).toBeInTheDocument();
    expect(screen.queryByText(/provider-token/)).not.toBeInTheDocument();
  });

  it("does not describe a probe transport failure as an unknown write", async () => {
    const user = userEvent.setup();
    render(
      <SecretReferenceCard
        initialReference={secretFixture}
        canWrite
        onWrite={async () => secretFixture}
        onTestConnection={async () => {
          throw new ApiTransportError(false, new Error("offline"));
        }}
      />,
    );
    await user.click(screen.getByRole("button", { name: /测试连接/ }));
    expect(
      await screen.findByText(
        "连接测试未完成；未修改 secret 引用，可以重新测试。",
      ),
    ).toBeInTheDocument();
    expect(screen.queryByText(/不要重试写操作/)).not.toBeInTheDocument();
    expect(screen.queryByText(/请先对账/)).not.toBeInTheDocument();
  });

  it("does not show success for an invalid checkedAt date-time", async () => {
    const user = userEvent.setup();
    const invalid = {
      ...connectionFixture,
      checkedAt: "not-a-date",
    };
    render(
      <SecretReferenceCard
        initialReference={secretFixture}
        canWrite
        onWrite={async () => secretFixture}
        onTestConnection={async () => {
          assertConnectionTestResult(invalid);
          return invalid;
        }}
      />,
    );
    await user.click(screen.getByRole("button", { name: /测试连接/ }));
    expect(
      await screen.findByText("Connection test contract violation"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("连接成功（结果已脱敏）"),
    ).not.toBeInTheDocument();
  });
});
