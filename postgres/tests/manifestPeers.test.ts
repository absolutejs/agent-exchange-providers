import { test, expect } from "bun:test";
import { resolve } from "node:path";
const root = resolve(import.meta.dir, "../..");
const json = (path: string) => Bun.file(resolve(root, path)).json();
test("every workspace manifest agrees with the installable peer contract", async () => {
  for (const name of (await json("package.json")).workspaces) {
    const p = await json(name + "/package.json");
    const m = await json(name + "/manifest.json");
    expect(m.identity.name).toBe(p.name);
    const peers = (m.requires?.peers ?? []) as {
      name: string;
      range: string;
      optional?: boolean;
    }[];
    expect(peers.length).toBe(Object.keys(p.peerDependencies ?? {}).length);
    for (const [key, range] of Object.entries(p.peerDependencies ?? {})) {
      const entry = peers.find((x) => x.name === key);
      expect(entry?.range).toBe(range as string);
      expect(entry?.optional ?? false).toBe(
        p.peerDependenciesMeta?.[key]?.optional ?? false,
      );
    }
  }
});
