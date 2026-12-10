import { expect, test } from "bun:test";
import { parseGitBatchBlobs } from "./git-batch-blobs";

const id = "a".repeat(40);
const other = "b".repeat(40);
const frame = (objectId: string, type: string, bytes: Buffer) =>
  Buffer.concat([Buffer.from(`${objectId} ${type} ${bytes.length}\n`), bytes, Buffer.from("\n")]);

test("decodes bounded binary blobs in request order", () => {
  const first = Buffer.from([0, 10, 255]);
  const second = Buffer.from("source\n");
  expect(parseGitBatchBlobs(Buffer.concat([frame(id, "blob", first), frame(other, "blob", second)]), [id, other]))
    .toEqual([first, second]);
});

test("rejects missing, nonblob, wrong, truncated, oversized, and extra batch output", () => {
  const good = frame(id, "blob", Buffer.from("x"));
  for (const [output, expected] of [
    [Buffer.from(`${id} missing\n`), [id]],
    [frame(id, "tree", Buffer.from("x")), [id]],
    [good, [other]],
    [good.subarray(0, -1), [id]],
    [Buffer.from(`${id} blob 16777217\n`), [id]],
    [Buffer.concat([good, Buffer.from("extra")]), [id]],
    [good, [id, other]],
  ] as const) {
    expect(() => parseGitBatchBlobs(output, expected)).toThrow();
  }
});
