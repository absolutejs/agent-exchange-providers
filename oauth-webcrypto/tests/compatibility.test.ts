import { expect, test } from "bun:test";
import { resolve } from "node:path";
test("OAuth providers stay on the supported Conformance line", async () => {
  const read = (dir: string) =>
    Bun.file(resolve(import.meta.dir, "../..", dir, "package.json")).json();
  const conformance = await read("conformance");
  for (const name of ["google", "microsoft", "oauth-webcrypto"]) {
    const pin = (await read(name)).dependencies[conformance.name];
    expect(Bun.semver.satisfies(conformance.version, "^" + pin)).toBe(true);
  }
});
