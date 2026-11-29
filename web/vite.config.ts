import { federation } from "@module-federation/vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const webRoot = fileURLToPath(new URL(".", import.meta.url));
const appRoot = fileURLToPath(new URL("./src/app", import.meta.url));
const testsRoot = fileURLToPath(new URL("./tests", import.meta.url));

export default defineConfig(({ mode }) => {
  const isPortal = mode === "portal";

  return {
    root: appRoot,
    base: "/",
    plugins: [
      react(),
      ...(isPortal
        ? [
            federation({
              name: "agentResources",
              filename: "remoteEntry.js",
              dts: false,
              exposes: {
                "./App": "./src/app/App.tsx",
              },
              shared: {
                antd: { singleton: true },
                react: { singleton: true },
                "react-dom": { singleton: true },
              },
            }),
          ]
        : []),
    ],
    resolve: {
      alias: {
        "@tests": testsRoot,
      },
    },
    server: {
      fs: {
        allow: [webRoot],
      },
    },
    build: {
      outDir: isPortal
        ? fileURLToPath(new URL("./dist/portal", import.meta.url))
        : fileURLToPath(new URL("./dist/standalone", import.meta.url)),
      emptyOutDir: true,
      manifest: true,
      sourcemap: false,
    },
    test: {
      environment: "jsdom",
      setupFiles: [fileURLToPath(new URL("./tests/common/setup.ts", import.meta.url))],
      include: ["../../tests/common/**/*.test.{ts,tsx}"],
      css: true,
    },
  };
});
