import {
  ApiOutlined,
  AppstoreOutlined,
  AuditOutlined,
  BarsOutlined,
  BookOutlined,
  BranchesOutlined,
  CloudServerOutlined,
  DatabaseOutlined,
  FileSearchOutlined,
  LockOutlined,
  MenuOutlined,
  SafetyCertificateOutlined,
  SearchOutlined,
  SettingOutlined,
  TeamOutlined,
} from "@ant-design/icons";
import {
  Alert,
  Avatar,
  Button,
  ConfigProvider,
  Drawer,
  Input,
  Layout,
  Menu,
  Space,
  Spin,
  Statistic,
  Tag,
  Typography,
} from "antd";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  ApiTransportError,
  ProblemDetailsError,
  isApiTransportError,
  isProblemDetailsError,
} from "../api/problem";
import { assertSessionContext } from "../api/types";
import type {
  CommonApi,
  ProblemDetails,
  SecretReference,
  TaskView,
  UiSessionContext,
} from "../api/types";
import { CallerSwitcher } from "../components/CallerSwitcher";
import { PermissionNotice } from "../components/PermissionNotice";
import { ProblemPanel } from "../components/ProblemPanel";
import { SecretReferenceCard } from "../components/SecretReferenceCard";
import { TaskStatusCard } from "../components/TaskStatusCard";
import { deliveryMode } from "./delivery";
import type { AppServices, U01DemoData } from "./services";
import "./app.css";

const { Header, Content, Sider } = Layout;

interface AppProps {
  readonly services: AppServices;
  readonly demo?: U01DemoData;
}

type LoadState =
  | { readonly kind: "loading" }
  | {
      readonly kind: "ready";
      readonly session: UiSessionContext;
      readonly appApi: CommonApi;
    }
  | { readonly kind: "failed"; readonly error: unknown };

function menuItems() {
  return [
    {
      key: "overview",
      icon: <AppstoreOutlined />,
      label: "总览",
    },
    {
      key: "tasks",
      icon: <AuditOutlined />,
      label: "任务与审计",
      disabled: true,
      extra: "U04",
    },
    {
      key: "resources",
      icon: <CloudServerOutlined />,
      label: "资源（后续切片）",
      children: [
        {
          key: "skill",
          icon: <BranchesOutlined />,
          label: "Skill · U02",
          disabled: true,
        },
        {
          key: "mcp",
          icon: <ApiOutlined />,
          label: "MCP · U02",
          disabled: true,
        },
        {
          key: "knowledge",
          icon: <BookOutlined />,
          label: "知识库 · U03",
          disabled: true,
        },
        {
          key: "ontology",
          icon: <DatabaseOutlined />,
          label: "本体库 · U03",
          disabled: true,
        },
      ],
    },
    {
      key: "access",
      icon: <TeamOutlined />,
      label: "访问与凭据",
      disabled: true,
      extra: "U04",
    },
    {
      key: "audit",
      icon: <FileSearchOutlined />,
      label: "审计检索",
      disabled: true,
      extra: "U04",
    },
  ];
}

function messageFor(error: unknown): string {
  if (error instanceof ProblemDetailsError) {
    return error.problem.title;
  }
  if (error instanceof ApiTransportError) {
    return error.message;
  }
  if (error instanceof Error) {
    return error.message;
  }
  return "发生未分类错误。";
}

function problemFrom(error: unknown): ProblemDetails | null {
  if (isProblemDetailsError(error)) {
    return error.problem;
  }
  return null;
}

function isAbortError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "name" in error &&
    error.name === "AbortError"
  );
}

function AppError({ error }: { readonly error: unknown }) {
  const problem = problemFrom(error);
  if (problem) {
    return <ProblemPanel problem={problem} />;
  }
  return (
    <section className="auth-boundary" aria-label="身份检查失败">
      <span className="boundary-icon">
        <LockOutlined />
      </span>
      <Typography.Text className="eyebrow">FOUNDATION BOUNDARY</Typography.Text>
      <Typography.Title level={1}>身份检查未完成</Typography.Title>
      <Typography.Paragraph>
        {messageFor(error)}
      </Typography.Paragraph>
      <Alert
        type="warning"
        showIcon
        title="此应用不创建本地身份，也不信任 postMessage 中的 tenant 或 caller。"
        description={
          isApiTransportError(error) && error.outcomeUnknown
            ? "写操作结果未知。请联系管理员对账，不要重试。"
            : "请通过 Foundation SSO 登录，并由 ARS BFF 返回已授权的 caller 列表。"
        }
      />
    </section>
  );
}

export function App({ services, demo }: AppProps) {
  const [loadState, setLoadState] = useState<LoadState>({ kind: "loading" });
  const [activeCallerId, setActiveCallerId] = useState("");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [taskId, setTaskId] = useState("");
  const [task, setTask] = useState<TaskView | undefined>(demo?.task);
  const [taskLoading, setTaskLoading] = useState(false);
  const [reconciling, setReconciling] = useState(false);
  const [taskError, setTaskError] = useState<string | null>(null);
  const [secretReference, setSecretReference] = useState<SecretReference | undefined>(
    demo?.secretReference,
  );
  const [secretWritePending, setSecretWritePending] = useState(false);
  const secretWritePendingRef = useRef(false);
  const callerEpoch = useRef(0);
  const requestSequence = useRef(0);
  const taskAbortController = useRef<AbortController | null>(null);

  useEffect(() => {
    let cancelled = false;
    void services
      .loadSession()
      .then((session) => {
        assertSessionContext(session);
        if (cancelled) {
          return;
        }
        const initialCaller =
          session.callers.find(
            (caller) => caller.callerId === session.activeCallerId,
          ) ?? session.callers[0];
        if (!initialCaller) {
          throw new Error("会话没有可用 caller");
        }
        setActiveCallerId(initialCaller.callerId);
        setLoadState({
          kind: "ready",
          session,
          appApi: services.createApi(initialCaller),
        });
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setLoadState({ kind: "failed", error });
        }
      });
    return () => {
      cancelled = true;
      callerEpoch.current += 1;
      requestSequence.current += 1;
      taskAbortController.current?.abort();
    };
  }, [services]);

  const ready = loadState.kind === "ready" ? loadState : null;
  const activeCaller = ready?.session.callers.find(
    (caller) => caller.callerId === activeCallerId,
  );
  const api = useMemo(() => {
    if (!activeCaller) {
      return null;
    }
    return services.createApi(activeCaller);
  }, [activeCaller, services]);

  function switchCaller(callerId: string) {
    if (!ready || secretWritePendingRef.current) {
      return;
    }
    const caller = ready.session.callers.find(
      (candidate) => candidate.callerId === callerId,
    );
    if (!caller) {
      return;
    }
    callerEpoch.current += 1;
    requestSequence.current += 1;
    taskAbortController.current?.abort();
    taskAbortController.current = null;
    setTaskLoading(false);
    setReconciling(false);
    setActiveCallerId(callerId);
    setLoadState({
      kind: "ready",
      session: ready.session,
      appApi: services.createApi(caller),
    });
    setTask(undefined);
    setTaskError(null);
    setSecretReference(demo?.secretReference);
  }

  async function searchTask() {
    if (!api || taskId.trim().length === 0) {
      return;
    }
    const requestApi = api;
    const issuedEpoch = callerEpoch.current;
    const requestId = ++requestSequence.current;
    taskAbortController.current?.abort();
    const controller = new AbortController();
    taskAbortController.current = controller;
    setReconciling(false);
    setTaskLoading(true);
    setTaskError(null);
    try {
      const next = await requestApi.getTask(taskId.trim(), controller.signal);
      if (
        requestSequence.current !== requestId ||
        callerEpoch.current !== issuedEpoch
      ) {
        return;
      }
      setTask(next);
    } catch (error) {
      if (
        controller.signal.aborted ||
        requestSequence.current !== requestId ||
        callerEpoch.current !== issuedEpoch
      ) {
        return;
      }
      setTaskError(messageFor(error));
    } finally {
      if (requestSequence.current === requestId) {
        setTaskLoading(false);
        if (taskAbortController.current === controller) {
          taskAbortController.current = null;
        }
      }
    }
  }

  async function reconcileTask() {
    if (!api || !task) {
      return;
    }
    const requestApi = api;
    const issuedTask = task;
    const issuedEpoch = callerEpoch.current;
    const requestId = ++requestSequence.current;
    taskAbortController.current?.abort();
    taskAbortController.current = null;
    setTaskLoading(false);
    setReconciling(true);
    setTaskError(null);
    try {
      const next = await requestApi.reconcileTask(issuedTask.id);
      if (
        requestSequence.current === requestId &&
        callerEpoch.current === issuedEpoch
      ) {
        setTask(next);
      }
    } catch (error) {
      if (
        requestSequence.current === requestId &&
        callerEpoch.current === issuedEpoch
      ) {
        setTaskError(messageFor(error));
      }
    } finally {
      if (
        requestSequence.current === requestId &&
        callerEpoch.current === issuedEpoch
      ) {
        setReconciling(false);
      }
    }
  }

  async function writeSecret(value: string) {
    const reference = secretReference?.reference;
    if (!api || !reference) {
      throw new Error("必须选择已有 secret reference；U01 不创建占位引用。");
    }
    const issuedEpoch = callerEpoch.current;
    secretWritePendingRef.current = true;
    setSecretWritePending(true);
    try {
      const next = await api.writeSecret(reference, value);
      if (callerEpoch.current === issuedEpoch) {
        setSecretReference(next);
      }
      return next;
    } catch (error) {
      if (isAbortError(error)) {
        throw new ApiTransportError(true, error);
      }
      throw error;
    } finally {
      secretWritePendingRef.current = false;
      setSecretWritePending(false);
    }
  }

  const nav = (
    <>
      <div className="brand-block">
        <span className="brand-mark">AR</span>
        <div>
          <strong>Agent Resources</strong>
          <span>management console</span>
        </div>
      </div>
      <Menu
        mode="inline"
        theme="dark"
        defaultSelectedKeys={["overview"]}
        items={menuItems()}
        className="shell-menu"
      />
      <div className="sider-boundary">
        <SafetyCertificateOutlined />
        <span>Portal 与 standalone 共用 BFF 身份</span>
      </div>
    </>
  );

  if (loadState.kind === "loading") {
    return (
      <div className="app-shell app-loading" aria-label="正在验证身份">
        <Spin size="large" />
        <Typography.Text>正在通过 Foundation BFF 验证会话…</Typography.Text>
      </div>
    );
  }

  if (loadState.kind === "failed") {
    return (
      <ConfigProvider
        theme={{
          token: {
            colorPrimary: "#176b5b",
            borderRadius: 8,
            fontFamily:
              '"Avenir Next", "Segoe UI", "PingFang SC", sans-serif',
          },
        }}
      >
        <main className="app-shell standalone-failure">
          <AppError error={loadState.error} />
        </main>
      </ConfigProvider>
    );
  }

  const session = loadState.session;
  const scopes = activeCaller?.scopes ?? [];
  const canWriteSecret = scopes.includes("secrets:write");
  const demoConnectionTest = demo?.connectionTest;

  return (
    <ConfigProvider
      theme={{
        token: {
          colorPrimary: "#176b5b",
          colorInfo: "#176b5b",
          borderRadius: 8,
          fontFamily:
            '"Avenir Next", "Segoe UI", "PingFang SC", sans-serif',
        },
        components: {
          Layout: {
            headerBg: "rgba(248, 250, 247, 0.94)",
            siderBg: "#12372f",
          },
          Menu: {
            darkItemBg: "#12372f",
            darkItemSelectedBg: "#24594e",
            darkItemHoverBg: "#1a493e",
          },
        },
      }}
    >
      <Layout className="app-shell" data-app-id="agent-resources-u01">
        <Sider width={246} className="desktop-sider" theme="dark">
          {nav}
        </Sider>
        <Drawer
          placement="left"
          open={mobileOpen}
          onClose={() => setMobileOpen(false)}
          size={280}
          className="mobile-drawer"
          getContainer={false}
          styles={{ body: { padding: 0, background: "#12372f" } }}
          title={null}
        >
          {nav}
        </Drawer>
        <Layout>
          <Header className="app-header">
            <Button
              className="mobile-menu-button"
              type="text"
              icon={<MenuOutlined />}
              aria-label="打开导航"
              onClick={() => setMobileOpen(true)}
            />
            <div className="header-context">
              <Typography.Text className="eyebrow">
                {deliveryMode === "portal" ? "PORTAL REMOTE" : "STANDALONE WEBUI"}
              </Typography.Text>
              <span>资源管理与请求身份控制台</span>
            </div>
            <div className="header-identity">
              <Tag icon={<SafetyCertificateOutlined />} color="green">
                BFF 会话已验证
              </Tag>
              <Avatar className="actor-avatar">
                {session.actor.displayName.slice(0, 1).toUpperCase()}
              </Avatar>
              <div>
                <strong>{session.actor.displayName}</strong>
                <small>tenant · {session.tenantId}</small>
              </div>
            </div>
          </Header>

          <Content className="app-content">
            <div className="content-wrap">
              <section className="hero">
                <div>
                  <Typography.Text className="eyebrow">U01 APPLICATION SHELL</Typography.Text>
                  <Typography.Title level={1}>清楚掌握当前请求是谁、能做什么。</Typography.Title>
                  <Typography.Paragraph>
                    caller 与 scope 来自 Foundation BFF。切换 caller 会重建请求上下文，
                    API、CallerScope 与 RLS 继续完成最终授权。
                  </Typography.Paragraph>
                </div>
                <div className="hero-stats">
                  <Statistic title="可用 caller" value={session.callers.length} />
                  <Statistic title="请求范围" value={scopes.length} suffix="项" />
                  <Statistic title="交付模式" value={deliveryMode === "portal" ? "Remote" : "WebUI"} />
                </div>
              </section>

              {demo ? (
                <Alert
                  className="fixture-banner"
                  type="info"
                  showIcon
                  title="U01 浏览器验收 fixture"
                  description="这里使用显式测试数据检查公共组件；它不是生产 SSO、生产 caller，也不会进入生产身份路径。"
                />
              ) : null}

              <fieldset
                disabled={secretWritePending}
                aria-busy={secretWritePending}
                aria-label="Caller 切换"
                className="caller-switch-fieldset"
                style={{
                  border: 0,
                  margin: 0,
                  minWidth: 0,
                  padding: 0,
                }}
              >
                <CallerSwitcher
                  callers={session.callers}
                  value={activeCallerId}
                  onChange={switchCaller}
                />
              </fieldset>
              {secretWritePending ? (
                <Typography.Text type="secondary">
                  凭据写入进行中；完成后才能切换 caller。
                </Typography.Text>
              ) : null}

              <section className="request-scope" aria-label="请求 scope">
                <div>
                  <Typography.Text className="eyebrow">REQUEST SCOPE</Typography.Text>
                  <Typography.Title level={3}>
                    {api?.scope.callerId ?? activeCallerId}
                  </Typography.Title>
                </div>
                <div className="scope-facts">
                  <Tag>source · {api?.scope.source ?? "server-session"}</Tag>
                  <Tag>tenant · {api?.scope.tenantId ?? session.tenantId}</Tag>
                  <Tag>server reauthorized</Tag>
                </div>
              </section>

              <div className="dashboard-grid">
                <section className="common-card task-search-card">
                  <div className="card-heading">
                    <span className="card-icon">
                      <SearchOutlined />
                    </span>
                    <div>
                      <Typography.Text className="eyebrow">TASK LOOKUP</Typography.Text>
                      <Typography.Title level={3}>按 ID 查询任务</Typography.Title>
                    </div>
                  </div>
                  <Space.Compact className="task-search">
                    <Input
                      aria-label="任务 ID"
                      placeholder="输入任务 ID"
                      value={taskId}
                      onChange={(event) => setTaskId(event.target.value)}
                      onPressEnter={() => void searchTask()}
                    />
                    <Button
                      type="primary"
                      loading={taskLoading}
                      onClick={() => void searchTask()}
                    >
                      查询
                    </Button>
                  </Space.Compact>
                  <Typography.Paragraph type="secondary" className="no-margin">
                    结果未知状态单独显示，并只进入对账，不自动重放副作用。
                  </Typography.Paragraph>
                </section>

                <PermissionNotice
                  actionLabel="Secret 写入"
                  requiredScope="secrets:write"
                  scopes={scopes}
                />

                {task ? (
                  <TaskStatusCard
                    task={task}
                    onReconcile={() => void reconcileTask()}
                    reconciling={reconciling}
                  />
                ) : (
                  <section className="common-card empty-task" aria-label="任务空状态">
                    <AuditOutlined />
                    <Typography.Title level={3}>尚未选择任务</Typography.Title>
                    <Typography.Text type="secondary">
                      输入有权限的任务 ID 后显示状态。
                    </Typography.Text>
                  </section>
                )}

                {demo?.problem ? <ProblemPanel problem={demo.problem} /> : null}

                <SecretReferenceCard
                  key={activeCallerId}
                  initialReference={secretReference}
                  canWrite={canWriteSecret}
                  onWrite={writeSecret}
                  onTestConnection={
                    demoConnectionTest
                      ? async () => demoConnectionTest
                      : api && secretReference
                        ? () =>
                            api.testSecretConnection(secretReference.reference)
                        : undefined
                  }
                />
              </div>

              {taskError ? (
                <Alert
                  type="error"
                  showIcon
                  closable
                  title={taskError}
                  onClose={() => setTaskError(null)}
                />
              ) : null}

              <footer className="shell-footer">
                <Space wrap>
                  <Tag icon={<SettingOutlined />}>U02–U04 业务页未在本 PR 实现</Tag>
                  <Tag icon={<UserSwitchMarker />}>
                    actor · {session.actor.id}
                  </Tag>
                </Space>
                <Typography.Text type="secondary">
                  前端控件只负责表达；最终授权来自 BFF、CallerScope 与 RLS。
                </Typography.Text>
              </footer>
            </div>
          </Content>
        </Layout>
      </Layout>
    </ConfigProvider>
  );
}

function UserSwitchMarker() {
  return <BarsOutlined />;
}

export default App;
