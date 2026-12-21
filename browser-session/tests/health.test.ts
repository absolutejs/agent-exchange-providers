import { expect, test } from "bun:test";
import { createBrowserSessionPool } from "../src";
import { createBrowserSessionHealthChecks } from "../src/health";

const scope = {
  ownerId: "alice",
  accountRef: "mailbox-a",
  resourceRef: "task",
  serviceOrigin: "https://service.example",
};

const resource = () => ({ page: {}, close: async () => {} });

const run = async (
  checks: ReturnType<typeof createBrowserSessionHealthChecks>,
  name: string,
) => {
  const check = checks.find((entry) => entry.name === name);
  if (!check) throw new Error(`no check ${name}`);
  return check.check();
};

test("names the three checks, all for the team", () => {
  const pool = createBrowserSessionPool({
    authorize: async () => true,
    launch: async () => resource(),
  });
  const checks = createBrowserSessionHealthChecks(pool, { graceMs: 0 });
  expect(checks.map((check) => check.name)).toEqual([
    "browser_session_launch",
    "browser_session_capacity",
    "browser_session_termination",
  ]);
  expect(checks.every((check) => check.describe?.audience === "team")).toBe(
    true,
  );
});

test("a failed launch warns; failures in a row fail; a launch clears it", async () => {
  let broken = true;
  const pool = createBrowserSessionPool({
    authorize: async () => true,
    launch: async () => {
      if (broken) throw new Error("chromium missing");
      return resource();
    },
  });
  const checks = createBrowserSessionHealthChecks(pool, { graceMs: 0 });
  await expect(pool.create("alice", scope)).rejects.toThrow();
  expect(await run(checks, "browser_session_launch")).toMatchObject({
    status: "warn",
  });
  await expect(pool.create("alice", scope)).rejects.toThrow();
  await expect(pool.create("alice", scope)).rejects.toThrow();
  expect(await run(checks, "browser_session_launch")).toMatchObject({
    message: "Browsers failed to start 3 times in a row",
    status: "fail",
  });
  broken = false;
  await pool.create("alice", scope);
  expect((await run(checks, "browser_session_launch")).status).toBe("warn");
  await pool.stop();
});

test("a launch the pool cut short isn't counted", async () => {
  let release!: () => void;
  const pool = createBrowserSessionPool({
    authorize: async () => true,
    launch: ({ signal }) =>
      new Promise<ReturnType<typeof resource>>((resolve, reject) => {
        release = () => resolve(resource());
        signal.addEventListener("abort", () => reject(new Error("aborted")));
      }),
  });
  const checks = createBrowserSessionHealthChecks(pool, { graceMs: 0 });
  const starting = pool.create("alice", scope).catch(() => undefined);
  await Promise.resolve();
  await pool.stop();
  await starting;
  expect(pool.metrics().launchFailures).toBe(0);
  expect((await run(checks, "browser_session_launch")).status).toBe("pass");
  release();
});

test("a full pool warns; a stopped pool fails", async () => {
  const pool = createBrowserSessionPool({
    authorize: async () => true,
    launch: async () => resource(),
  });
  const checks = createBrowserSessionHealthChecks(pool, { graceMs: 0 });
  expect(await run(checks, "browser_session_capacity")).toMatchObject({
    message: "0 of 1 browser session in use",
    status: "pass",
  });
  await pool.create("alice", scope);
  await expect(pool.create("alice", scope)).rejects.toThrow("capacity");
  expect(await run(checks, "browser_session_capacity")).toMatchObject({
    observed: { capacity: 1, occupied: 1, refusals: 1 },
    status: "warn",
  });
  await pool.stop();
  expect((await run(checks, "browser_session_capacity")).status).toBe("fail");
});

test("a browser that didn't close fails at once, even while starting", async () => {
  const pool = createBrowserSessionPool({
    authorize: async () => true,
    launch: async () => ({
      page: {},
      close: async () => {
        throw new Error("still running");
      },
    }),
  });
  const checks = createBrowserSessionHealthChecks(pool);
  const session = await pool.create("alice", scope);
  await expect(pool.close("alice", session.id)).rejects.toThrow();
  expect(await run(checks, "browser_session_termination")).toMatchObject({
    message:
      "1 browser didn't confirm it closed; its process may still be running",
    status: "fail",
  });
});

test("the startup grace passes a failing launch check with wouldBe", async () => {
  const pool = createBrowserSessionPool({
    authorize: async () => true,
    launch: async () => {
      throw new Error("no browser");
    },
  });
  const checks = createBrowserSessionHealthChecks(pool);
  for (let attempt = 0; attempt < 3; attempt += 1)
    await expect(pool.create("alice", scope)).rejects.toThrow();
  expect(await run(checks, "browser_session_launch")).toMatchObject({
    observed: { wouldBe: "fail" },
    status: "pass",
  });
});

test("messages never carry the owner, account or origin", async () => {
  const pool = createBrowserSessionPool({
    authorize: async () => true,
    launch: async () => {
      throw new Error("https://service.example mailbox-a alice");
    },
  });
  const checks = createBrowserSessionHealthChecks(pool, { graceMs: 0 });
  await expect(pool.create("alice", scope)).rejects.toThrow();
  const text = JSON.stringify(
    await Promise.all(checks.map((check) => check.check())),
  );
  for (const secret of ["alice", "mailbox-a", "service.example"])
    expect(text).not.toContain(secret);
});
