import { readFile } from "node:fs/promises";
import { gunzipSync } from "node:zlib";
import { beforeEach, expect, test, vi } from "vitest";

import { getStringFromS3 } from "../src/aws.s3.js";
import processMail from "../src/index.js";
import { report, rptrecord } from "../src/schema.js";

const { insert, values, where } = vi.hoisted(() => {
  const values = vi.fn();
  return { insert: vi.fn(() => ({ values })), values, where: vi.fn() };
});

vi.mock("../src/aws.s3.js", () => ({ getStringFromS3: vi.fn() }));
vi.mock("../src/database.drizzle.js", () => ({
  pool: { insert, select: () => ({ from: () => ({ where }) }) },
}));

const event = {
  Records: [{ s3: { bucket: { name: "fixture-bucket" }, object: { key: "fixture" } } }],
} as AWSLambda.S3Event;

beforeEach(() => {
  vi.clearAllMocks();
  where.mockResolvedValue([]);
  values.mockResolvedValue([{ insertId: 42 }]);
});

test.each([
  ["gzip", readFile("test/payloads/gzipMime", "utf8"), "Yahoo"],
  ["zip", readFile("test/payloads/zipMime", "utf8"), "google.com"],
])("processes a %s fixture through the S3 handler", async (_format, fixture, org) => {
  vi.mocked(getStringFromS3).mockResolvedValue(await fixture);

  await processMail(event);

  expect(getStringFromS3).toHaveBeenCalledExactlyOnceWith("fixture-bucket", "fixture");
  expect(insert).toHaveBeenNthCalledWith(1, report);
  expect(insert).toHaveBeenNthCalledWith(2, rptrecord);
  expect(values).toHaveBeenNthCalledWith(1, expect.objectContaining({ org }));
  expect(values).toHaveBeenNthCalledWith(
    2,
    expect.arrayContaining([expect.objectContaining({ serial: 42 })]),
  );
  const stored = values.mock.calls[0]?.[0] as { raw_xml: string };
  expect(gunzipSync(Buffer.from(stored.raw_xml, "base64")).toString()).toContain("<feedback>");
});

test("does not write a report already found by the database lookup", async () => {
  vi.mocked(getStringFromS3).mockResolvedValue(await readFile("test/payloads/zipMime", "utf8"));
  where.mockResolvedValue([{ serial: 42 }]);

  await processMail(event);

  expect(where).toHaveBeenCalledOnce();
  expect(insert).not.toHaveBeenCalled();
});
