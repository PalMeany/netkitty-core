// Drives the built wasm package through real fetch and WebSocket. The argument is either
// the path of the fake_server example, started here on a loopback port, as
// scripts/test-wasm.sh does, or the URL of a running server.

import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// Fails the run if the process is still here after `milliseconds`. The timer is unref'd, so it
// keeps nothing alive itself.
function failAfter(milliseconds, what) {
  return setTimeout(() => {
    const running = process.getActiveResourcesInfo().join(", ");
    console.error(`FAILED: ${what} (still running: ${running})`);
    process.exit(1);
  }, milliseconds).unref();
}

const wholeRun = failAfter(120_000, "the smoke test took too long");

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(import.meta.url);
const netkitty = require(join(root, "build/wasm/nodejs/netkitty_wasm.js"));

const target = process.argv[2];
const server = target.startsWith("http")
  ? null
  : spawn(target, { stdio: ["ignore", "pipe", "inherit"] });
const url = server
  ? await new Promise((resolve, reject) => {
      server.stdout.on("data", (chunk) => {
        const match = /listening on (\S+)/.exec(chunk.toString());
        if (match) resolve(match[1]);
      });
      server.on("exit", () => reject(new Error("the server exited")));
    })
  : target;

function check(condition, message) {
  if (!condition) throw new Error(`FAILED: ${message}`);
  console.log(`ok: ${message}`);
}

async function until(condition, what) {
  for (let attempt = 0; attempt < 500; attempt += 1) {
    if (condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`timed out waiting for ${what}`);
}

try {
  const password = "correct horse battery staple";
  const email = `smoke-${Date.now()}@example.com`;

  check(netkitty.defaultServerUrl() === "https://api.netkitty.dev", "default server URL");

  const first = new netkitty.NetKittyClient(url, "Node one");
  const info = await first.instance();
  check(info.service === "netkitty", "instance over real fetch");

  const created = first.prepareRegistration(email, password, "password_and_secret_key");
  check(created.secretKey.startsWith("NK1-"), "credentials before anything is sent");
  await first.completeRegistration();
  check(first.isUnlocked(), "register in secret key mode");
  await first.sync();

  const id = first.createItem("host", { label: "from node", address: "192.0.2.1" });
  const report = await first.sync();
  check(report.pushed === 1, "push over real fetch");

  const second = new netkitty.NetKittyClient(url, "Node two");
  let refused;
  try {
    await second.login(email, password);
  } catch (error) {
    refused = error.code;
  }
  check(refused === "secret_key_required", "errors carry a stable code");
  await second.login(email, password, created.secretKey);
  await second.sync();
  check(second.getItem(id).data.label === "from node", "second client pulled the item");

  const modes = [];
  second.startLive((event) => {
    if (event.type === "mode") modes.push(event.mode);
  });
  await until(() => modes.includes("connected"), "the events socket");
  check(true, "live events over real WebSocket");

  const liveId = first.createItem("host", { label: "pushed live", address: "192.0.2.2" });
  await first.sync();
  await until(() => second.getItem(liveId) !== null, "the live pull");
  check(true, "a vault_changed event triggered a pull");

  second.stopLive();
  second.lock();
  check(!second.isUnlocked(), "lock discards the session");
  console.log("wasm smoke test passed");
} finally {
  server?.kill();
}

// A locked client must leave nothing behind, so nothing here calls `process.exit` on the way
// out: this process ends by itself once the event loop is empty, or it fails below.
clearTimeout(wholeRun);
failAfter(5_000, "something is still running after lock");
