import { createServer } from "node:http";
import { access, mkdir, mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { extname, resolve } from "node:path";
import { chromium } from "@playwright/test";

const webRoot = resolve(import.meta.dirname, "../..");
const standaloneDir = resolve(webRoot, "dist/standalone");
const portalDir = resolve(webRoot, "dist/portal");
const requestedEvidenceDir = process.env.WP253_EVIDENCE_DIR?.trim();
const outputDir = requestedEvidenceDir
  ? resolve(requestedEvidenceDir)
  : await mkdtemp(resolve(tmpdir(), "ars-u01-browser-"));
const sessionFixture = {
  actor: { id: "actor-fixture-qa", displayName: "Lin QA" },
  tenantId: "tenant-lab",
  activeCallerId: "caller-platform-ops",
  callers: [
    {
      callerId: "caller-platform-ops",
      displayName: "Platform Operations",
      tenantId: "tenant-lab",
      scopes: ["tasks:read", "tasks:reconcile", "secrets:write", "audit:read"],
    },
    {
      callerId: "caller-docs",
      displayName: "Docs Operations",
      tenantId: "tenant-lab",
      scopes: ["tasks:read"],
    },
  ],
};

const taskFixture = {
  id: "task-shadow-42",
  status: "outcome_unknown",
  summary: "provider 是否已提交无法确认；保留原请求证据等待对账。",
  updatedAt: "2026-11-23T15:20:00Z",
  requestId: "req-fixture-42",
  revision: 7,
};

const cancelRequestedTaskFixture = {
  ...taskFixture,
  status: "cancel_requested",
  summary: "已持久化取消请求，等待执行器确认。",
  revision: 8,
};

const secretFixture = {
  reference: "secret://tenant-lab/provider/key",
  updatedAt: "2026-11-23T15:12:00Z",
  revision: 4,
};

const connectionFixture = {
  redacted: true,
  outcome: "succeeded",
  provider: "fixture-provider",
  checkedAt: "2026-12-31t23:59:60.12345678901234567890z",
  requestId: "req-fixture-probe",
};

const problemFixture = {
  type: "https://errors.agent-resources.example/scope-denied",
  title: "当前 caller 无权执行此操作",
  status: 403,
  detail: "请求 scope 缺少 secrets:write。",
  instance: "/api/v1/secrets/secret://lab/provider",
  code: "caller_scope_denied",
  requestId: "req-fixture-403",
};

const contentTypes = {
  ".css": "text/css",
  ".html": "text/html",
  ".js": "text/javascript",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

function json(response, status, body) {
  response.writeHead(status, {
    "cache-control": "no-store",
    "content-type": "application/json",
  });
  response.end(JSON.stringify(body));
}

async function startProductServer(
  directory,
  {
    apiFixtures = false,
    sessionDelayMs = 0,
    sessionStatus = 200,
    sessionTransportFailure = false,
  } = {},
) {
  const state = { taskQueries: 0, reconcileQueries: 0, secretWrites: 0 };
  const server = createServer(async (request, response) => {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    if (request.method === "OPTIONS") {
      response.writeHead(204, {
        "access-control-allow-headers": "content-type, x-ars-caller-id",
        "access-control-allow-methods": "GET, POST, PUT, OPTIONS",
        "access-control-allow-origin": "*",
      });
      response.end();
      return;
    }

    if (apiFixtures && url.pathname === "/api/v1/ui/session") {
      if (sessionDelayMs > 0) {
        await new Promise((resolvePromise) => setTimeout(resolvePromise, sessionDelayMs));
      }
      if (sessionTransportFailure) {
        request.socket.destroy();
        return;
      }
      if (sessionStatus >= 400) {
        json(response, sessionStatus, {
          ...problemFixture,
          status: sessionStatus,
          title: "Foundation session unavailable",
        });
      } else {
        json(response, 200, sessionFixture);
      }
      return;
    }
    if (
      apiFixtures &&
      request.method === "GET" &&
      /^\/api\/v1\/tasks\/[^/]+$/.test(url.pathname)
    ) {
      state.taskQueries += 1;
      const id = decodeURIComponent(url.pathname.split("/").at(-1));
      const task =
        state.taskQueries % 2 === 1
          ? taskFixture
          : cancelRequestedTaskFixture;
      json(response, 200, { ...task, id });
      return;
    }
    if (
      apiFixtures &&
      request.method === "POST" &&
      /^\/api\/v1\/tasks\/[^/]+\/reconcile$/.test(url.pathname)
    ) {
      state.reconcileQueries += 1;
      json(response, 202, {
        ...taskFixture,
        status: "running",
        revision: taskFixture.revision + 1,
      });
      return;
    }
    if (
      apiFixtures &&
      request.method === "PUT" &&
      /^\/api\/v1\/secrets\/.+$/.test(url.pathname)
    ) {
      state.secretWrites += 1;
      json(response, 200, { ...secretFixture, revision: secretFixture.revision + 1 });
      return;
    }
    if (
      apiFixtures &&
      request.method === "POST" &&
      /^\/api\/v1\/secrets\/.+\/connection-tests$/.test(url.pathname)
    ) {
      json(response, 200, connectionFixture);
      return;
    }

    try {
      const pathname = url.pathname === "/" ? "/index.html" : url.pathname;
      const file = resolve(directory, "." + pathname);
      if (!file.startsWith(directory)) {
        response.writeHead(403).end();
        return;
      }
      const body = await readFile(file);
      response.writeHead(200, {
        "cache-control": "no-store",
        "content-type": contentTypes[extname(file)] ?? "application/octet-stream",
      });
      response.end(body);
    } catch {
      response.writeHead(404).end();
    }
  });

  await new Promise((resolvePromise) => {
    server.listen(0, "127.0.0.1", resolvePromise);
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("product server did not expose a port");
  }
  return {
    origin: "http://127.0.0.1:" + address.port,
    state,
    close: () => new Promise((resolvePromise) => server.close(resolvePromise)),
  };
}

function portalHostHtml(caseName, sharedMapPath) {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <style>
      .hero { display: block; grid-template-columns: none; gap: 2px; padding: 1px 2px; }
      .hero h1 { color: rgb(1, 2, 3); font-family: monospace; font-size: 11px; font-weight: 400; letter-spacing: 0; line-height: 12px; }
      .common-card { padding: 3px; border-radius: 1px; background: rgb(240, 241, 242); }
      .auth-boundary { display: block; padding: 4px; border-radius: 2px; background: rgb(230, 231, 232); }
      .desktop-sider.brand-block { display: block; position: relative; height: auto; padding: 5px; }
      #host-probe { position: absolute; left: -10000px; top: 0; width: 400px; height: 400px; }
    </style>
  </head>
  <body>
    <div id="host-probe">
      <div class="hero"><h1>host hero</h1></div>
      <div class="common-card">host card</div>
      <div class="auth-boundary">host boundary</div>
      <div class="desktop-sider brand-block">host brand</div>
    </div>
    <div id="root"></div>
    <script type="module">
      (async () => {
        const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
        const selectors = [
          ".hero",
          ".hero h1",
          ".common-card",
          ".auth-boundary",
          ".desktop-sider.brand-block",
        ];
        const properties = [
          "display",
          "position",
          "height",
          "padding",
          "gap",
          "grid-template-columns",
          "color",
          "font-family",
          "font-size",
          "font-weight",
          "letter-spacing",
          "line-height",
          "border-radius",
          "background-color",
        ];
        const capture = () => Object.fromEntries(selectors.map((selector) => {
          const style = getComputedStyle(document.querySelector("#host-probe " + selector));
          return [selector, Object.fromEntries(properties.map((property) => [property, style.getPropertyValue(property)]))];
        }));
        const baseline = capture();
        const state = { caseName: ${JSON.stringify(caseName)}, baseline, afterLoad: null, afterMount: null, afterUnmount: null, negativeControlDetected: null, error: null };
        window.__portalState = state;
        try {
          if (${JSON.stringify(caseName)} === "css-negative") {
            const injected = document.createElement("style");
            injected.textContent = ".hero { display: grid; padding: 22px 0 34px; gap: 36px; }";
            document.head.append(injected);
            await wait(50);
            state.afterLoad = capture();
            state.negativeControlDetected = JSON.stringify(state.afterLoad) !== JSON.stringify(baseline);
            return;
          }
          const shared = await import(${JSON.stringify(sharedMapPath)});
          const remote = await import("/remoteEntry.js");
          await remote.init({}, [], { name: "u01-production-test-host" });
          const factory = await remote.get("./App");
          state.afterLoad = capture();
          const remoteModule = factory();
          const resolveShared = async (name) => {
            let value = await shared.usedShared[name].get();
            if (typeof value === "function") value = value();
            return value.default ?? value;
          };
          const React = await resolveShared("react");
          const ReactDOM = await resolveShared("react-dom/client");
          const session = ${JSON.stringify(sessionFixture)};
          const task = ${JSON.stringify(cancelRequestedTaskFixture)};
          const secret = ${JSON.stringify(secretFixture)};
          const problem = ${JSON.stringify(problemFixture)};
          const demo = {
            problem,
            task,
            secretReference: secret,
            connectionTest: ${JSON.stringify(connectionFixture)},
          };
          const services = {
            async loadSession() { return structuredClone(session); },
            createApi(caller) {
              return {
                scope: Object.freeze({
                  callerId: caller.callerId,
                  tenantId: caller.tenantId,
                  scopes: Object.freeze([...caller.scopes]),
                  source: "server-session",
                }),
                async getTask(id) { return { ...structuredClone(task), id }; },
                async reconcileTask() { return { ...structuredClone(task), status: "running" }; },
                async writeSecret() {
                  if (${JSON.stringify(caseName)} === "abort") {
                    throw new DOMException("The operation was aborted.", "AbortError");
                  }
                  return { ...structuredClone(secret), revision: secret.revision + 1 };
                },
                async testSecretConnection() { return structuredClone(${JSON.stringify(connectionFixture)}); },
              };
            },
          };
          const root = ReactDOM.createRoot(document.getElementById("root"));
          root.render(React.createElement(remoteModule.default, { services, demo }));
          window.__unmountPortal = () => {
            root.unmount();
            state.afterUnmount = capture();
          };
          await wait(500);
          state.afterMount = capture();
        } catch (error) {
          state.error = String(error?.stack ?? error);
          document.body.dataset.portalError = state.error;
        }
      })();
    </script>
  </body>
</html>`;
}

async function startPortalHostServer(sharedMapPath) {
  const directory = portalDir;
  const server = createServer(async (request, response) => {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    if (
      url.pathname === "/host.html" ||
      url.pathname === "/host-abort.html" ||
      url.pathname === "/host-css-negative.html"
    ) {
      response.writeHead(200, {
        "cache-control": "no-store",
        "content-type": "text/html",
      });
      const caseName =
        url.pathname === "/host-abort.html"
          ? "abort"
          : url.pathname === "/host-css-negative.html"
            ? "css-negative"
            : "normal";
      response.end(portalHostHtml(caseName, sharedMapPath));
      return;
    }
    try {
      const pathname = url.pathname === "/" ? "/index.html" : url.pathname;
      const file = resolve(directory, "." + pathname);
      if (!file.startsWith(directory)) {
        response.writeHead(403).end();
        return;
      }
      const body = await readFile(file);
      response.writeHead(200, {
        "cache-control": "no-store",
        "content-type": contentTypes[extname(file)] ?? "application/octet-stream",
      });
      response.end(body);
    } catch {
      response.writeHead(404).end();
    }
  });
  await new Promise((resolvePromise) => {
    server.listen(0, "127.0.0.1", resolvePromise);
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("portal host server did not expose a port");
  }
  return {
    origin: "http://127.0.0.1:" + address.port,
    close: () => new Promise((resolvePromise) => server.close(resolvePromise)),
  };
}

function watchPage(page) {
  const consoleErrors = [];
  const pageErrors = [];
  const failedRequests = [];
  const unexpectedResponses = [];
  page.on("console", (message) => {
    if (message.type() === "error") {
      consoleErrors.push(message.text());
    }
  });
  page.on("pageerror", (error) => pageErrors.push(error.message));
  page.on("requestfailed", (request) => {
    failedRequests.push(request.url() + ": " + request.failure()?.errorText);
  });
  page.on("response", (response) => {
    if (response.status() >= 400) {
      unexpectedResponses.push(response.status() + " " + response.url());
    }
  });
  return () => ({ consoleErrors, pageErrors, failedRequests, unexpectedResponses });
}

function assertClean(label, errors) {
  if (
    errors.consoleErrors.length ||
    errors.pageErrors.length ||
    errors.failedRequests.length ||
    errors.unexpectedResponses.length
  ) {
    throw new Error(label + " browser errors: " + JSON.stringify(errors));
  }
}

async function assertLayout(page, label) {
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  if (overflow > 1) {
    throw new Error(label + " has horizontal overflow: " + overflow);
  }
  const layoutProblem = await page.evaluate(() => {
    const root = document.querySelector(".app-shell");
    if (!root) return "missing .app-shell";
    const cards = [...root.querySelectorAll(".dashboard-grid > *")]
      .map((element) => element.getBoundingClientRect())
      .filter((rect) => rect.width > 0 && rect.height > 0);
    for (let index = 0; index < cards.length; index += 1) {
      for (let other = index + 1; other < cards.length; other += 1) {
        const left = cards[index];
        const right = cards[other];
        const overlapX = Math.min(left.right, right.right) - Math.max(left.left, right.left);
        const overlapY = Math.min(left.bottom, right.bottom) - Math.max(left.top, right.top);
        if (overlapX > 2 && overlapY > 2) return "dashboard cards overlap";
      }
    }
    const controls = [...root.querySelectorAll("button, input, [role=combobox]")]
      .filter((element) => {
        const style = getComputedStyle(element);
        return (
          style.visibility !== "hidden" &&
          style.display !== "none" &&
          element.closest('[aria-hidden="true"]') === null &&
          !element.closest(".ant-drawer:not(.ant-drawer-open)") &&
          element.getBoundingClientRect().width > 0
        );
      })
      .map((element) => ({
        label: element.getAttribute("aria-label") ?? element.textContent ?? element.tagName,
        rect: element.getBoundingClientRect(),
      }));
    const outside = controls.find(
      ({ rect }) => rect.left < -1 || rect.right > window.innerWidth + 1,
    );
    if (outside) {
      return `control extends outside viewport: ${outside.label} [${outside.rect.left}, ${outside.rect.right}]`;
    }
    const parseColor = (value) => {
      const match = value.match(/rgba?\(([^)]+)\)/);
      if (!match) return null;
      const parts = (match[1].match(/[0-9.]+/g) ?? []).map(Number);
      return parts.length >= 3 ? parts.slice(0, 4) : null;
    };
    const luminance = ([red, green, blue]) => {
      const channel = (value) => {
        const normalized = value / 255;
        return normalized <= 0.04045
          ? normalized / 12.92
          : ((normalized + 0.055) / 1.055) ** 2.4;
      };
      return 0.2126 * channel(red) + 0.7152 * channel(green) + 0.0722 * channel(blue);
    };
    const selected = root.querySelector(".shell-menu .ant-menu-item-selected");
    if (!selected) return "missing selected menu item";
    const selectedStyle = getComputedStyle(selected);
    const foreground = parseColor(selectedStyle.color);
    const background = parseColor(selectedStyle.backgroundColor);
    if (!foreground || !background) {
      return `cannot evaluate selected menu contrast: ${selectedStyle.color} / ${selectedStyle.backgroundColor}`;
    }
    const backgroundRgb = background.length === 4 && background[3] < 1
      ? background.slice(0, 3).map((value) => value * background[3] + 255 * (1 - background[3]))
      : background.slice(0, 3);
    const bright = Math.max(luminance(foreground.slice(0, 3)), luminance(backgroundRgb));
    const dark = Math.min(luminance(foreground.slice(0, 3)), luminance(backgroundRgb));
    const contrast = (bright + 0.05) / (dark + 0.05);
    if (contrast < 4.5) {
      return `selected menu contrast ${contrast.toFixed(2)}: ${selectedStyle.color} on ${selectedStyle.backgroundColor}`;
    }
    return null;
  });
  if (layoutProblem) {
    throw new Error(label + " layout: " + layoutProblem);
  }
}

async function assertStandalone(page, label) {
  await page.getByRole("heading", {
    name: /清楚掌握当前请求是谁/,
  }).waitFor({ timeout: 15_000 });
  const input = page.getByLabel("任务 ID");
  await input.fill("task-shadow-42");

  for (let query = 1; query <= 2; query += 1) {
    const responsePromise = page.waitForResponse(
      (response) =>
        response.request().method() === "GET" &&
        response.url().includes("/api/v1/tasks/task-shadow-42"),
      { timeout: 5_000 },
    );
    await page.getByRole("button", { name: /查\s*询/ }).click();
    const response = await responsePromise;
    if (!response.ok()) {
      throw new Error(
        `${label} task query ${query} returned ${response.status()}`,
      );
    }
    const expectedStatus = query === 1 ? "结果未知" : "取消已请求";
    await page.getByText(expectedStatus, { exact: true }).waitFor({ timeout: 5_000 });
  }
  await page.waitForFunction(
    () => !document.querySelector("button.ant-btn-loading"),
    undefined,
    { timeout: 5_000 },
  );
  if (label === "mobile") {
    await page.getByRole("button", { name: "打开导航" }).click();
    const drawer = page.locator(".ant-drawer").filter({ visible: true });
    await drawer.getByText("任务与审计", { exact: true }).waitFor();
    await drawer.getByRole("button", { name: "Close" }).click();
    await page.waitForTimeout(300);
  }
}

async function assertPortalHost(page, label) {
  await page.locator("#root .app-shell").waitFor({ timeout: 15_000 });
  await page.getByText("取消已请求", { exact: true }).waitFor();
  const state = await page.evaluate(() => window.__portalState);
  if (state.error) {
    throw new Error(`${label} Portal host failed: ${state.error}`);
  }
  const baseline = JSON.stringify(state.baseline);
  if (JSON.stringify(state.afterLoad) !== baseline) {
    throw new Error(
      `${label} Portal CSS changed host styles during load: ` +
        JSON.stringify({ before: state.baseline, afterLoad: state.afterLoad }),
    );
  }
  if (JSON.stringify(state.afterMount) !== baseline) {
    throw new Error(
      `${label} Portal CSS changed host styles after mount: ` +
        JSON.stringify({ before: state.baseline, afterMount: state.afterMount }),
    );
  }
  await page.getByRole("button", { name: /测试连接/ }).click();
  await page.getByText("连接成功（结果已脱敏）").waitFor();
  if (label === "mobile") {
    await page.getByRole("button", { name: "打开导航" }).click();
    const drawer = page.locator(".ant-drawer").filter({ visible: true });
    await drawer.getByText("任务与审计", { exact: true }).waitFor();
    await drawer.getByRole("button", { name: "Close" }).click();
    await page.waitForTimeout(300);
  }
  return state;
}

async function assertPortalAbort(page) {
  await page.locator("#root .app-shell").waitFor({ timeout: 15_000 });
  await page.getByRole("button", { name: /写入新值/ }).click();
  await page.getByLabel("新 secret 值").fill("native-abort-value");
  await page.getByRole("button", { name: "保存引用" }).click();
  await page
    .getByText("请求结果未知。请先对账，不要重试写操作。")
    .waitFor({ timeout: 5_000 });
  await page.getByText("写入结果未知，已禁止再次提交。").waitFor();
  if ((await page.getByText("The operation was aborted.").count()) !== 0) {
    throw new Error("native AbortError was shown as a definite failure");
  }
  if (!(await page.getByRole("button", { name: /写入新值/ }).isDisabled())) {
    throw new Error("secret retry remained enabled after an unknown outcome");
  }
  if (
    !(await page.getByRole("combobox", { name: "当前 caller" }).isEnabled())
  ) {
    throw new Error("caller switching was not restored after native AbortError");
  }
}

let browser;
let standaloneServer;
let slowStandaloneServer;
let failureStandaloneServer;
let transportFailureStandaloneServer;
let portalServer;
try {
  await access(resolve(standaloneDir, "index.html"));
  await access(resolve(portalDir, "remoteEntry.js"));
  const manifestDirectory = await readFile(
    resolve(portalDir, ".vite/manifest.json"),
    "utf8",
  );
  const portalManifest = JSON.parse(manifestDirectory);
  const sharedMapPath =
    Object.values(portalManifest)
      .map((entry) => entry.file)
      .find((file) => typeof file === "string" && file.includes("localSharedImportMap")) ?? null;
  if (!sharedMapPath) {
    throw new Error("Portal manifest did not contain the shared import map");
  }

  await mkdir(outputDir, { recursive: true });
  standaloneServer = await startProductServer(standaloneDir, { apiFixtures: true });
  slowStandaloneServer = await startProductServer(standaloneDir, {
    apiFixtures: true,
    sessionDelayMs: 1_500,
  });
  failureStandaloneServer = await startProductServer(standaloneDir, {
    apiFixtures: true,
    sessionStatus: 401,
  });
  transportFailureStandaloneServer = await startProductServer(standaloneDir, {
    apiFixtures: true,
    sessionTransportFailure: true,
  });
  portalServer = await startPortalHostServer("/" + sharedMapPath);
  browser = await chromium.launch({ headless: true });

  const loadingPage = await browser.newPage({ viewport: { width: 1024, height: 768 } });
  const loadingPageErrors = [];
  loadingPage.on("pageerror", (error) => loadingPageErrors.push(error.message));
  await loadingPage.goto(slowStandaloneServer.origin + "/", {
    waitUntil: "domcontentloaded",
  });
  await loadingPage.locator("#root > .app-shell.app-loading").waitFor();
  const loadingStyles = await loadingPage.evaluate(() => {
    const loading = document.querySelector("#root > .app-shell.app-loading");
    const style = getComputedStyle(loading);
    return {
      display: style.display,
      minHeight: style.minHeight,
      fontFamily: style.fontFamily,
    };
  });
  if (
    loadingStyles.display !== "grid" ||
    loadingStyles.minHeight !== "768px" ||
    !loadingStyles.fontFamily.includes("Avenir Next")
  ) {
    throw new Error("standalone loading boundary is outside the scoped styles: " + JSON.stringify(loadingStyles));
  }
  if (loadingPageErrors.length) {
    throw new Error("standalone loading page errors: " + JSON.stringify(loadingPageErrors));
  }
  await loadingPage.screenshot({
    path: resolve(outputDir, "u01-standalone-loading.png"),
    fullPage: true,
  });
  await loadingPage.close();

  const failurePage = await browser.newPage({ viewport: { width: 1024, height: 768 } });
  const failurePageErrors = [];
  failurePage.on("pageerror", (error) => failurePageErrors.push(error.message));
  await failurePage.goto(failureStandaloneServer.origin + "/", {
    waitUntil: "networkidle",
  });
  await failurePage.getByLabel("RFC 9457 错误").waitFor();
  const failureStyles = await failurePage.evaluate(() => {
    const shell = document.querySelector("#root > .app-shell.standalone-failure");
    const panel = shell?.querySelector(".problem-panel");
    const shellStyle = getComputedStyle(shell);
    const panelStyle = getComputedStyle(panel);
    return {
      shellDisplay: shellStyle.display,
      shellMinHeight: shellStyle.minHeight,
      shellBackground: shellStyle.backgroundImage,
      panelDisplay: panelStyle.display,
      panelPadding: panelStyle.padding,
      panelBackground: panelStyle.backgroundColor,
    };
  });
  if (
    failureStyles.shellDisplay !== "grid" ||
    failureStyles.shellMinHeight !== "768px" ||
    failureStyles.shellBackground === "none" ||
    failureStyles.panelDisplay !== "block" ||
    failureStyles.panelPadding !== "22px" ||
    failureStyles.panelBackground === "rgba(0, 0, 0, 0)"
  ) {
    throw new Error("standalone ProblemPanel is outside the scoped styles: " + JSON.stringify(failureStyles));
  }
  if (failurePageErrors.length) {
    throw new Error("standalone failure page errors: " + JSON.stringify(failurePageErrors));
  }
  await failurePage.screenshot({
    path: resolve(outputDir, "u01-standalone-problem-failure.png"),
    fullPage: true,
  });
  await failurePage.close();

  const transportFailurePage = await browser.newPage({
    viewport: { width: 1024, height: 768 },
  });
  const transportFailureErrors = [];
  transportFailurePage.on("pageerror", (error) => transportFailureErrors.push(error.message));
  await transportFailurePage.goto(transportFailureStandaloneServer.origin + "/", {
    waitUntil: "networkidle",
  });
  await transportFailurePage.getByRole("heading", { name: "身份检查未完成" }).waitFor();
  const transportFailureStyles = await transportFailurePage.evaluate(() => {
    const shell = document.querySelector("#root > .app-shell.standalone-failure");
    const boundary = shell?.querySelector(".auth-boundary");
    const shellStyle = getComputedStyle(shell);
    const boundaryStyle = getComputedStyle(boundary);
    return {
      shellDisplay: shellStyle.display,
      shellMinHeight: shellStyle.minHeight,
      shellBackground: shellStyle.backgroundImage,
      boundaryDisplay: boundaryStyle.display,
      boundaryPadding: boundaryStyle.padding,
      boundaryBackground: boundaryStyle.backgroundColor,
    };
  });
  if (
    transportFailureStyles.shellDisplay !== "grid" ||
    transportFailureStyles.shellMinHeight !== "768px" ||
    transportFailureStyles.shellBackground === "none" ||
    transportFailureStyles.boundaryDisplay !== "flex" ||
    transportFailureStyles.boundaryPadding !== "42px" ||
    transportFailureStyles.boundaryBackground === "rgba(0, 0, 0, 0)"
  ) {
    throw new Error(
      "standalone auth boundary is outside the scoped styles: " +
        JSON.stringify(transportFailureStyles),
    );
  }
  if (transportFailureErrors.length) {
    throw new Error(
      "standalone transport failure page errors: " +
        JSON.stringify(transportFailureErrors),
    );
  }
  await transportFailurePage.screenshot({
    path: resolve(outputDir, "u01-standalone-auth-failure.png"),
    fullPage: true,
  });
  await transportFailurePage.close();

  for (const [label, viewport] of [
    ["desktop", { width: 1440, height: 900 }],
    ["mobile", { width: 390, height: 844 }],
  ]) {
    const page = await browser.newPage({ viewport });
    const errors = watchPage(page);
    await page.goto(standaloneServer.origin + "/", { waitUntil: "networkidle" });
    await assertStandalone(page, label);
    await assertLayout(page, `standalone-${label}`);
    await page.screenshot({
      path: resolve(outputDir, `u01-standalone-${label}.png`),
      fullPage: true,
    });
    assertClean(`standalone-${label}`, errors());
    await page.close();
  }
  if (standaloneServer.state.taskQueries !== 4) {
    throw new Error(
      "standalone task query count was " +
        standaloneServer.state.taskQueries +
        ", expected 4 after two queries at two viewports",
    );
  }

  for (const [label, viewport] of [
    ["desktop", { width: 1440, height: 900 }],
    ["mobile", { width: 390, height: 844 }],
  ]) {
    const page = await browser.newPage({ viewport });
    const errors = watchPage(page);
    await page.goto(portalServer.origin + "/host.html", { waitUntil: "networkidle" });
    const state = await assertPortalHost(page, label);
    await assertLayout(page, `portal-${label}`);
    await page.screenshot({
      path: resolve(outputDir, `u01-portal-${label}.png`),
      fullPage: true,
    });
    await page.evaluate(() => window.__unmountPortal?.());
    const afterUnmount = await page.evaluate(() => window.__portalState.afterUnmount);
    if (afterUnmount !== null && JSON.stringify(afterUnmount) !== JSON.stringify(state.baseline)) {
      throw new Error(`${label} Portal host styles changed after unmount`);
    }
    assertClean(`portal-${label}`, errors());
    await page.close();
  }

  const cssNegative = await browser.newPage({ viewport: { width: 1024, height: 768 } });
  const cssNegativeErrors = watchPage(cssNegative);
  await cssNegative.goto(portalServer.origin + "/host-css-negative.html", {
    waitUntil: "networkidle",
  });
  await cssNegative.waitForFunction(() => window.__portalState?.negativeControlDetected !== null);
  const negativeState = await cssNegative.evaluate(() => window.__portalState);
  if (negativeState.negativeControlDetected !== true) {
    throw new Error("Portal host CSS negative control did not detect an injected collision");
  }
  assertClean("portal-css-negative", cssNegativeErrors());
  await cssNegative.close();

  const abortPage = await browser.newPage({ viewport: { width: 1024, height: 768 } });
  const abortErrors = watchPage(abortPage);
  await abortPage.goto(portalServer.origin + "/host-abort.html", {
    waitUntil: "networkidle",
  });
  await assertPortalAbort(abortPage);
  await assertLayout(abortPage, "portal-abort");
  await abortPage.screenshot({
    path: resolve(outputDir, "u01-portal-abort.png"),
    fullPage: true,
  });
  assertClean("portal-abort", abortErrors());
  await abortPage.close();

  process.stdout.write(
    "browser-check PASS\n" +
      "standalone production main task queries: " +
      standaloneServer.state.taskQueries +
      "\n" +
      "portal host CSS computed-style negative control: detected\n" +
      "portal native AbortError unknown UI: passed\n" +
      "standalone loading/failure scoped styles: passed\n" +
      [
        "u01-standalone-loading.png",
        "u01-standalone-problem-failure.png",
        "u01-standalone-auth-failure.png",
        "u01-standalone-desktop.png",
        "u01-standalone-mobile.png",
        "u01-portal-desktop.png",
        "u01-portal-mobile.png",
        "u01-portal-abort.png",
      ]
        .map((file) => resolve(outputDir, file))
        .join("\n") +
      "\n",
  );
} finally {
  await browser?.close();
  await standaloneServer?.close();
  await slowStandaloneServer?.close();
  await failureStandaloneServer?.close();
  await transportFailureStandaloneServer?.close();
  await portalServer?.close();
}
