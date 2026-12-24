import { expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

const root = resolve(import.meta.dir, "..", "..");

for (const workflow of ["release.yml", "benchmark-calibration.yml"]) {
  test(`${workflow} only uses protected qualification funds`, async () => {
    const source = Bun.YAML.parse(await readFile(join(root, ".github/workflows", workflow), "utf8"));
    const jobs = Object.values(source.jobs) as Array<{environment?: string; steps: Array<{env?: Record<string, string>}>}>;
    const consumers = jobs.filter(job => job.steps.some(step =>
      step.env?.COMPLETION_API_KEY || step.env?.OPENROUTER_API_KEY));
    expect(consumers).toHaveLength(3);
    for (const job of consumers) {
      expect(job.environment).toBe("qualification");
      for (const step of job.steps) {
        for (const key of ["COMPLETION_API_KEY", "OPENROUTER_API_KEY"]) {
          if (step.env?.[key] !== undefined) expect(step.env[key]).toBe("${{ secrets.POSTIL_CLI_QUALIFICATION_KEY }}");
        }
      }
    }
  });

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
await Bun.write(args[args.indexOf("--output") + 1], process.env.CREDENTIAL_TEST_RESPONSE);
process.stdout.write("200");
`, { mode: 0o700 });
    const valid = { limit: 5, limit_remaining: 1, limit_reset: null, include_byok_in_limit: true };
    const probe = async (data: object) => {
      const child = Bun.spawn(["bash", "-c", step.run!], {
        cwd: root,
        env: { PATH: directory + ":" + process.env.PATH, COMPLETION_API_KEY: generated,
          RUNNER_TEMP: directory, CREDENTIAL_TEST_RECEIPT: receipt,
          CREDENTIAL_TEST_RESPONSE: JSON.stringify({ data }) }, stdout: "pipe", stderr: "pipe",
      });
      return child.exited;
    };
    for (const patch of [
      { limit: null }, { limit: 5.01 }, { limit_reset: "monthly" }, { limit_reset: undefined },
      { limit_remaining: null }, { limit_remaining: "1" }, { limit_remaining: 0.99 },
      { limit_remaining: 5.01 }, { include_byok_in_limit: false },
    ]) expect(await probe({ ...valid, ...patch })).not.toBe(0);
    expect(await probe(valid)).toBe(0);
    expect(await probe({ ...valid, limit: 4.99, limit_remaining: 1.01 })).toBe(0);
    const observed = JSON.parse(await readFile(receipt, "utf8"));
    expect(observed).toEqual({ inArgv: false, correctHeader: true });
  });
}
