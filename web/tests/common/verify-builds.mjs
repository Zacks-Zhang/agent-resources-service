import { access, readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { extname, resolve } from "node:path";

const root = resolve(import.meta.dirname, "../..");
const standaloneDir = resolve(root, "dist/standalone");
const portalDir = resolve(root, "dist/portal");

async function entryFrom(manifestPath) {
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  const entry = Object.values(manifest).find(
    (item) => item.isEntry && item.src.endsWith(".html"),
  );
  if (!entry) {
    throw new Error("No application entry in " + manifestPath);
  }
  return entry;
}

const standaloneEntry = await entryFrom(
  resolve(standaloneDir, ".vite/manifest.json"),
);
const portalEntry = await entryFrom(resolve(portalDir, ".vite/manifest.json"));
const portalManifest = JSON.parse(
  await readFile(resolve(portalDir, ".vite/manifest.json"), "utf8"),
);

if (standaloneEntry.src !== portalEntry.src) {
  throw new Error(
    "Delivery builds do not share the application entry: " +
      standaloneEntry.src +
      " != " +
      portalEntry.src,
  );
}

if (!portalManifest["App.tsx"]?.isEntry) {
  throw new Error("Portal manifest did not expose App.tsx");
}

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
  standaloneEntry.src +
    "\nstandalone: index only + HTTP smoke\nportal: index + remoteEntry.js + HTTP smoke\n",
);
