import { spawn } from "node:child_process";
import { mkdir, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { chromium } from "@playwright/test";

const webRoot = resolve(import.meta.dirname, "../..");
const requestedEvidenceDir = process.env.WP253_EVIDENCE_DIR?.trim();
const outputDir = requestedEvidenceDir
  ? resolve(requestedEvidenceDir)
  : await mkdtemp(resolve(tmpdir(), "ars-u01-browser-"));
const baseUrl = "http://127.0.0.1:4173";
const server = spawn(
  process.platform === "win32" ? "npm.cmd" : "npm",
  ["run", "dev", "--", "--host", "127.0.0.1", "--port", "4173", "--strictPort"],
  {
    cwd: webRoot,
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, BROWSER: "none" },
  },
);

let serverOutput = "";
server.stdout.on("data", (chunk) => {
  serverOutput += chunk.toString();
});
server.stderr.on("data", (chunk) => {
  serverOutput += chunk.toString();
});

async function waitForServer() {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(baseUrl + "/harness.html");
      if (response.ok) {
        return;
      }
    } catch {
      // Vite is still starting.
    }
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 250));
  }
  throw new Error("Vite server did not start\n" + serverOutput);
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
  return () => ({
    consoleErrors,
    pageErrors,
    failedRequests,
    unexpectedResponses,
  });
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
  const hostStyles = await page.evaluate(() => {
    const body = getComputedStyle(document.body);
    return {
      margin: body.margin,
      fontFamily: body.fontFamily,
      boxSizing: body.boxSizing,
      backgroundColor: body.backgroundColor,
    };
  });
  if (
    hostStyles.margin !== "8px" ||
    hostStyles.fontFamily.includes("Avenir Next") ||
    hostStyles.boxSizing !== "content-box" ||
    hostStyles.backgroundColor === "rgb(244, 246, 242)"
  ) {
    throw new Error(label + " leaked App styles into the Portal host: " + JSON.stringify(hostStyles));
  }
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  if (overflow > 1) {
    throw new Error(label + " has horizontal overflow: " + overflow);
  }

  const layoutProblem = await page.evaluate(() => {
    const cards = [...document.querySelectorAll(".dashboard-grid > *")]
      .map((element) => element.getBoundingClientRect())
      .filter((rect) => rect.width > 0 && rect.height > 0);
    for (let index = 0; index < cards.length; index += 1) {
      for (let other = index + 1; other < cards.length; other += 1) {
        const left = cards[index];
        const right = cards[other];
        const overlapX = Math.min(left.right, right.right) - Math.max(left.left, right.left);
        const overlapY = Math.min(left.bottom, right.bottom) - Math.max(left.top, right.top);
        if (overlapX > 2 && overlapY > 2) {
          return "dashboard cards overlap";
        }
      }
    }
    const controls = [...document.querySelectorAll("button, input, [role=combobox]")]
      .filter((element) => {
        const style = getComputedStyle(element);
        return (
          style.visibility !== "hidden" &&
          style.display !== "none" &&
          element.closest('[aria-hidden="true"]') === null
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
      return (
        "control extends outside the viewport: " +
        outside.label +
        " [" +
        outside.rect.left +
        ", " +
        outside.rect.right +
        "]"
      );
    }
    return null;
  });
  if (layoutProblem) {
    throw new Error(label + " layout: " + layoutProblem);
  }
}

let browser;
try {
  await mkdir(outputDir, { recursive: true });
  await waitForServer();
  browser = await chromium.launch({ headless: true });

  const desktop = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const desktopErrors = watchPage(desktop);
  await desktop.goto(baseUrl + "/harness.html", { waitUntil: "networkidle" });
  await desktop.getByRole("heading", { name: /清楚掌握当前请求是谁/ }).waitFor();
  await desktop
    .getByTestId("task-status-card")
    .getByText("结果未知", { exact: true })
    .waitFor();
  await desktop.getByText("RFC 9457 PROBLEM").waitFor();
  await desktop.getByRole("button", { name: /测试连接/ }).click();
  await desktop.getByText("连接成功（结果已脱敏）").waitFor();
  await desktop.getByRole("button", { name: "开始对账" }).click();
  await desktop.getByText("运行中", { exact: true }).waitFor();
  await desktop.getByRole("combobox", { name: "当前 caller" }).click();
  await desktop.getByText("Docs Operations", { exact: true }).click();
  await desktop.getByText("Secret 写入 不可用").waitFor();
  await desktop.screenshot({
    path: resolve(outputDir, "u01-desktop.png"),
    fullPage: true,
  });
  await assertLayout(desktop, "desktop");
  assertClean("desktop", desktopErrors());

  const mobile = await browser.newPage({ viewport: { width: 390, height: 844 } });
  const mobileErrors = watchPage(mobile);
  await mobile.goto(baseUrl + "/harness.html", { waitUntil: "networkidle" });
  await mobile.getByRole("heading", { name: /清楚掌握当前请求是谁/ }).waitFor();
  await mobile.getByRole("button", { name: "打开导航" }).click();
  const mobileDrawer = mobile.locator(".ant-drawer").filter({ visible: true });
  await mobileDrawer
    .getByText("任务与审计", { exact: true })
    .waitFor();
  await mobileDrawer.getByRole("button", { name: "Close" }).click();
  await mobile.waitForTimeout(500);
  await mobile.screenshot({
    path: resolve(outputDir, "u01-mobile.png"),
    fullPage: true,
  });
  await assertLayout(mobile, "mobile");
  assertClean("mobile", mobileErrors());

  const diagnostics = await browser.newPage({
    viewport: { width: 1024, height: 768 },
  });
  const diagnosticErrors = watchPage(diagnostics);
  await diagnostics.goto(baseUrl + "/harness.html?case=invalid-checked-at", {
    waitUntil: "networkidle",
  });
  await diagnostics.getByRole("button", { name: /测试连接/ }).click();
  await diagnostics
    .getByText("Connection test contract violation")
    .waitFor();
  if (
    (await diagnostics.getByText("连接成功（结果已脱敏）").count()) !== 0
  ) {
    throw new Error("Invalid checkedAt was displayed as a successful probe");
  }

  await diagnostics.goto(
    baseUrl + "/harness.html?case=probe-transport-error",
    { waitUntil: "networkidle" },
  );
  await diagnostics.getByRole("button", { name: /测试连接/ }).click();
  await diagnostics
    .getByText("连接测试未完成；未修改 secret 引用，可以重新测试。")
    .waitFor();
  if ((await diagnostics.getByText(/请求结果未知/).count()) !== 0) {
    throw new Error("Read-only probe was classified as an unknown write");
  }
  assertClean("diagnostics", diagnosticErrors());

  process.stdout.write(
    "browser-check PASS\n" +
      resolve(outputDir, "u01-desktop.png") +
      "\n" +
      resolve(outputDir, "u01-mobile.png") +
      "\n",
  );
} finally {
  await browser?.close();
  server.kill("SIGTERM");
}
