import { access, readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, resolve } from "node:path";

const root = resolve(import.meta.dirname, "../..");
const standaloneDir = resolve(root, "dist/standalone");
const portalDir = resolve(root, "dist/portal");

const mainEntryMarker = "Missing application root";
const appEntryMarker = "清楚掌握当前请求是谁";

async function readManifest(directory) {
  return JSON.parse(
    await readFile(resolve(directory, ".vite/manifest.json"), "utf8"),
  );
}

function assertManifestEntry(manifest, key, label) {
  const entry = manifest[key];
  if (!entry?.isEntry) {
    throw new Error(`${label} manifest did not declare ${key} as an entry`);
  }
  return entry;
}

function collectBundleFiles(manifest, key, visited = new Set()) {
  if (visited.has(key)) {
    return visited;
  }
  visited.add(key);
  const item = manifest[key];
  if (!item) {
    throw new Error(`Manifest entry ${key} is missing`);
  }
  for (const imported of item.imports ?? []) {
    collectBundleFiles(manifest, imported, visited);
  }
  return visited;
}

async function bundleText(directory, manifest, entryKey) {
  const files = [...collectBundleFiles(manifest, entryKey)]
    .map((key) => manifest[key]?.file)
    .filter((file) => typeof file === "string" && file.endsWith(".js"));
  if (files.length === 0) {
    throw new Error(`${entryKey} did not resolve to a JavaScript bundle`);
  }
  return (
    await Promise.all(
      files.map(async (file) => {
        const path = resolve(directory, file);
        if (!path.startsWith(directory)) {
          throw new Error(`${entryKey} referenced a path outside its product`);
        }
        return readFile(path, "utf8");
      }),
    )
  ).join("\n");
}

function assertSharedApplicationMarkers(label, source) {
  for (const [marker, description] of [
    [mainEntryMarker, "src/main.tsx"],
    [appEntryMarker, "App component"],
  ]) {
    if (!source.includes(marker)) {
      throw new Error(`${label} bundle did not include the shared ${description}`);
    }
  }
}

function assertPortalAppExposure(manifest, remoteEntrySource) {
  assertManifestEntry(manifest, "App.tsx", "Portal");
  if (!remoteEntrySource.includes('"./App"')) {
    throw new Error("Portal remoteEntry did not expose ./App");
  }
}

function expectFailure(label, callback) {
  try {
    callback();
  } catch {
    return;
  }
  throw new Error(`Negative control unexpectedly passed: ${label}`);
}

function cssSelectors(source) {
  if (/@(import|charset|namespace)\b/i.test(source)) {
    throw new Error("CSS isolation contract rejects document-level at-rules");
  }
  const selectors = [];
  const nestedAtRules = /^@(media|supports|layer|container|scope|starting-style)\b/i;
  const declarationOnlyAtRules = /^@(keyframes|-webkit-keyframes|font-face|counter-style|property)\b/i;
  function walk(block) {
    block = block.replace(/@layer\s+[^;{}]+;/gi, "");
    let cursor = 0;
    while (cursor < block.length) {
      const open = block.indexOf("{", cursor);
      if (open < 0) {
        const trailing = block.slice(cursor).trim();
        if (trailing && !trailing.startsWith("/*")) {
          throw new Error("CSS contains an unsupported block-less fragment");
        }
        return;
      }
      let depth = 0;
      let close = -1;
      for (let index = open; index < block.length; index += 1) {
        if (block[index] === "{") depth += 1;
        if (block[index] === "}") depth -= 1;
        if (depth === 0) {
          close = index;
          break;
        }
      }
      if (close < 0) throw new Error("Unbalanced CSS");
      const header = block.slice(cursor, open).trim();
      const body = block.slice(open + 1, close);
      if (nestedAtRules.test(header)) {
        walk(body);
      } else if (declarationOnlyAtRules.test(header)) {
        // These at-rules cannot introduce DOM selectors.
      } else if (header.startsWith("@")) {
        throw new Error(`CSS contains unsupported at-rule: ${header.split(/\s/)[0]}`);
      } else {
        selectors.push(...header.split(",").map((selector) => selector.trim()));
      }
      cursor = close + 1;
    }
  }
  walk(source);
  return selectors;
}

function assertScopedApplicationCss(source, label) {
  const unsafe = cssSelectors(source).filter(
    (selector) =>
      selector !== ".app-shell" &&
      !selector.startsWith(".app-shell ") &&
      !selector.startsWith(".app-shell.") &&
      !selector.startsWith(".app-shell:") &&
      !selector.startsWith(".app-shell[") &&
      selector !== "body.ars-standalone-body",
  );
  if (unsafe.length > 0) {
    throw new Error(`${label} contains unscoped selectors: ${unsafe.join(", ")}`);
  }
  return cssSelectors(source).length;
}

const applicationCss = await readFile(
  resolve(root, "src/app/app.css"),
  "utf8",
);
const applicationCssSelectorCount = assertScopedApplicationCss(applicationCss, "app.css");

const standaloneManifest = await readManifest(standaloneDir);
const portalManifest = await readManifest(portalDir);
const portalCssFiles = [
  ...new Set(
    Object.values(portalManifest).flatMap((entry) => entry.css ?? []),
  ),
];
if (portalCssFiles.length === 0) {
  throw new Error("Portal manifest did not reference any CSS");
}
let portalCssSelectorCount = 0;
for (const cssFile of portalCssFiles) {
  portalCssSelectorCount += assertScopedApplicationCss(
    await readFile(resolve(portalDir, cssFile), "utf8"),
    "Portal CSS " + cssFile,
  );
}
const standaloneEntry = assertManifestEntry(
  standaloneManifest,
  "index.html",
  "Standalone",
);
const portalEntry = assertManifestEntry(portalManifest, "index.html", "Portal");
const standaloneSource = await bundleText(
  standaloneDir,
  standaloneManifest,
  "index.html",
);
const portalSource = await bundleText(portalDir, portalManifest, "index.html");
assertSharedApplicationMarkers("Standalone", standaloneSource);
assertSharedApplicationMarkers("Portal", portalSource);

const portalRemoteEntrySource = await readFile(
  resolve(portalDir, "remoteEntry.js"),
  "utf8",
);
assertPortalAppExposure(portalManifest, portalRemoteEntrySource);

expectFailure("bundle without shared markers", () => {
  assertSharedApplicationMarkers("Negative", "");
});
const portalWithoutAppEntry = structuredClone(portalManifest);
delete portalWithoutAppEntry["App.tsx"];
expectFailure("portal without App exposure", () => {
  assertPortalAppExposure(portalWithoutAppEntry, portalRemoteEntrySource);
});
expectFailure("unscoped application selector", () => {
  assertScopedApplicationCss(".hero { display: grid; }", "negative");
});
expectFailure("@layer selector scope bypass", () => {
  assertScopedApplicationCss("@layer base { :root { color: red; } }", "negative");
});
expectFailure("blockless CSS import", () => {
  assertScopedApplicationCss('@import url("host.css"); .app-shell { color: red; }', "negative");
});

await access(resolve(standaloneDir, "index.html"));
await access(resolve(portalDir, "index.html"));
await access(resolve(portalDir, "remoteEntry.js"));

let standaloneHasRemote = true;
try {
  await access(resolve(standaloneDir, "remoteEntry.js"));
} catch {
  standaloneHasRemote = false;
}
if (standaloneHasRemote) {
  throw new Error("Standalone build unexpectedly emitted remoteEntry.js");
}

const contentTypes = {
  ".css": "text/css",
  ".html": "text/html",
  ".js": "text/javascript",
  ".json": "application/json",
};

async function smokeStaticProduct(directory, label, extraPaths = []) {
  const server = createServer(async (request, response) => {
    try {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const pathname = url.pathname === "/" ? "/index.html" : url.pathname;
      const file = resolve(directory, "." + pathname);
      if (!file.startsWith(directory)) {
        response.writeHead(403).end();
        return;
      }
      const body = await readFile(file);
      response.writeHead(200, {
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
  try {
    const address = server.address();
    if (!address || typeof address === "string") {
      throw new Error(label + " smoke server did not expose a port");
    }
    const origin = "http://127.0.0.1:" + address.port;
    const index = await fetch(origin + "/");
    if (!index.ok) {
      throw new Error(label + " index returned " + index.status);
    }
    const html = await index.text();
    const assets = [...html.matchAll(/(?:src|href)="(\/[^"]+)"/g)].map(
      (match) => match[1],
    );
    for (const asset of new Set([...assets, ...extraPaths])) {
      const response = await fetch(origin + asset);
      if (!response.ok) {
        throw new Error(label + " asset " + asset + " returned " + response.status);
      }
    }
  } finally {
    await new Promise((resolvePromise) => server.close(resolvePromise));
  }
}

await smokeStaticProduct(standaloneDir, "standalone");
await smokeStaticProduct(portalDir, "portal", ["/remoteEntry.js"]);

process.stdout.write(
  `${standaloneEntry.src} → ${standaloneEntry.file}\n` +
    "standalone: shared main/App markers + index only + HTTP smoke\n" +
    `${portalEntry.src} → ${portalEntry.file}\n` +
    "portal: shared main/App markers + ./App exposure + index + remoteEntry.js + HTTP smoke\n" +
    `CSS scope: app.css ${applicationCssSelectorCount} selectors, Portal ${portalCssSelectorCount} selectors; 0 unscoped\n` +
    "negative controls: 5 failed as expected\n",
);
