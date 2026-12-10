import { expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

const root = resolve(import.meta.dir, "..", "..");

for (const workflow of ["release.yml", "benchmark-calibration.yml"]) {
  test(`${workflow} keeps the provider credential out of curl arguments`, async () => {
    const source = Bun.YAML.parse(await readFile(join(root, ".github/workflows", workflow), "utf8")) as {
      jobs: Record<string, { steps?: Array<{ name?: string; run?: string }> }>;
    };
    const step = Object.values(source.jobs).flatMap(job => job.steps ?? [])
      .find(step => step.name === "Require a working OpenRouter credential");
    if (!step?.run) throw new Error("Provider credential step missing");
    const directory = await mkdtemp(join(tmpdir(), "postil-credential-transport-"));
    const receipt = join(directory, "receipt.json");
    const generated = randomBytes(32).toString("hex");
    await writeFile(join(directory, "curl"), `#!/usr/bin/env bun
const args = process.argv.slice(2);
const input = args.includes("@-") ? await Bun.stdin.text() : "";
await Bun.write(process.env.CREDENTIAL_TEST_RECEIPT, JSON.stringify({
  inArgv: args.some(value => value.includes(process.env.COMPLETION_API_KEY)),
  correctHeader: input === "Authorization: Bearer " + process.env.COMPLETION_API_KEY + "\\n"
}));
process.stdout.write("200");
`, { mode: 0o700 });
    await writeFile(join(directory, "jq"), '#!/usr/bin/env bun\nprocess.exit(process.argv.some(value => value.includes("limit_remaining < 1")) ? 1 : 0);\n', { mode: 0o700 });
    const child = Bun.spawn(["bash", "-c", step.run], {
      env: { PATH: directory + ":" + process.env.PATH, COMPLETION_API_KEY: generated,
        CREDENTIAL_TEST_RECEIPT: receipt }, stdout: "pipe", stderr: "pipe",
    });
    expect(await child.exited).toBe(0);
    const observed = JSON.parse(await readFile(receipt, "utf8"));
    expect(observed).toEqual({ inArgv: false, correctHeader: true });
  });
}
