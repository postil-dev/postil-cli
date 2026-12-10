import { spawnSync } from "node:child_process";

const MAX_BLOB_BYTES = 16 * 1024 * 1024;

export function parseGitBatchBlobs(
  output: Buffer,
  expectedIds: readonly (string | undefined)[],
): Buffer[] {
  const blobs: Buffer[] = [];
  let offset = 0;
  for (const expectedId of expectedIds) {
    const endHeader = output.indexOf(10, offset);
    if (endHeader < 0) throw new Error("Git batch blob header is missing");
    const header = /^([0-9a-f]{40,64}) blob ([0-9]+)$/u.exec(output.toString("ascii", offset, endHeader));
    if (header === null || (expectedId !== undefined && header[1] !== expectedId)) {
      throw new Error("Git batch object is missing, not a blob, or has unexpected identity");
    }
    const length = Number(header[2]);
    const start = endHeader + 1;
    const end = start + length;
    if (!Number.isSafeInteger(length) || length > MAX_BLOB_BYTES || end >= output.length || output[end] !== 10) {
      throw new Error("Git batch blob is oversized or truncated");
    }
    blobs.push(output.subarray(start, end));
    offset = end + 1;
  }
  if (offset !== output.length) throw new Error("Git batch returned unexpected object output");
  return blobs;
}

export function readNamedGitBlobs(
  repositoryRoot: string,
  references: readonly string[],
  expectedIds: readonly (string | undefined)[] = references.map(() => undefined),
): Buffer[] {
  if (references.length !== expectedIds.length || references.some((ref) => ref.includes("\n") || ref.includes("\0"))) {
    throw new Error("Invalid Git batch request");
  }
  if (references.length === 0) return [];
  const result = spawnSync("git", ["cat-file", "--batch"], {
    cwd: repositoryRoot,
    input: Buffer.from(references.join("\n") + "\n"),
    encoding: "buffer",
    timeout: 15_000,
    maxBuffer: references.length * (MAX_BLOB_BYTES + 128) + 1,
  });
  if (result.error || result.status !== 0 || result.signal !== null) {
    throw new Error("Git batch blob read failed", { cause: result.error });
  }
  return parseGitBatchBlobs(result.stdout, expectedIds);
}
