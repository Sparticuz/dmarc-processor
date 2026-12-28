import { readFile } from "node:fs/promises";
import { gunzipSync } from "node:zlib";
import { beforeEach, expect, expectTypeOf, test, vi } from "vitest";

import { getStringFromS3 } from "../src/aws.s3.js";
import processMail from "../src/index.js";
import { parseXml } from "../src/parser.js";

const { query, release } = vi.hoisted(() => ({
  query: vi.fn<({ sql }: { sql: string }, parameters: unknown[]) => unknown>(),
  release: vi.fn(),
}));

vi.mock("../src/aws.s3.js", () => ({ getStringFromS3: vi.fn() }));
vi.mock("mysql2/promise", () => ({
  createPool: () => ({
    getConnection: () => ({ query, release }),
    query: (options: { sql: string }, parameters: unknown[]) => {
      if (!options.sql.startsWith("select")) throw new Error("write outside transaction");
      return query(options, parameters);
    },
  }),
}));

const event = {
  Records: [{ s3: { bucket: { name: "fixture-bucket" }, object: { key: "fixture" } } }],
} as AWSLambda.S3Event;

const statements = () => query.mock.calls.map(([{ sql }]) => sql.split(" ", 1)[0]);

beforeEach(async () => {
  vi.clearAllMocks();
  vi.mocked(getStringFromS3).mockResolvedValue(await readFile("test/payloads/zipMime", "utf8"));
  query.mockImplementation(({ sql }) => sql.startsWith("select") ? [[]] : [{ insertId: 42 }]);
});

test.each([
  ["gzip", "Yahoo"],
  ["zip", "google.com"],
])("processes a %s fixture through the S3 handler", async (format, org) => {
  if (format === "gzip") vi.mocked(getStringFromS3).mockResolvedValue(await readFile("test/payloads/gzipMime", "utf8"));
  await processMail(event);
  expect(getStringFromS3).toHaveBeenCalledExactlyOnceWith("fixture-bucket", "fixture");
  const inserts = query.mock.calls.filter(([{ sql }]) => sql.startsWith("insert"));
  expect(inserts).toHaveLength(2);
  const [header, detail] = inserts;
  expect(header?.[0].sql).toContain("insert into `report`");
  expect(header?.[1]).toContain(org);
  expect(detail?.[0].sql).toContain("insert into `rptrecord`");
  expect(detail?.[0].sql).toContain("INET_ATON(?)");
  expect(detail?.[1]).toContain(42);
  const raw = header?.[1].find((v) => typeof v === "string" && v.startsWith("H4sI"));
  const xml = gunzipSync(Buffer.from(String(raw), "base64")).toString();
  expect(xml).toContain("<feedback>");
  const { feedback } = parseXml(xml);
  expect(query.mock.calls[0]?.[1]).toEqual([
    feedback.policy_published.domain,
    org,
    feedback.report_metadata.report_id,
  ]);
});

const reportKey = /`domain` = \? and .*`org` = \? and .*`reportid` = \?/;

test("skips only the matching domain, organization and report ID", async () => {
  query.mockImplementation(({ sql }) => sql.startsWith("select") ? [[[42]]] : [{}]);
  await processMail(event);
  const lookup = query.mock.calls.find(([{ sql }]) => sql.startsWith("select"));
  expect(lookup?.[0].sql).toMatch(reportKey);
  expect(lookup?.[1]).toEqual([expect.any(String), "google.com", expect.any(String)]);
  expect(statements()).not.toContain("insert");
});

test("models policy dispositions as database strings, not numeric enums", () => {
  type Records = ReturnType<typeof parseXml>["feedback"]["record"];
  type Row = Exclude<Records, unknown[]>["row"];
  expectTypeOf<NonNullable<Row["policy_evaluated"]["disposition"]>>()
    .toEqualTypeOf<"none" | "quarantine" | "reject" | "unknown">();
});

test("keeps leading zeroes in opaque report IDs", () => {
  const { feedback } = parseXml("<feedback><report_metadata><report_id>000123</report_id></report_metadata></feedback>");
  expect(feedback.report_metadata.report_id).toBe("000123");
});

test("rolls back a failed detail write and commits the report on retry", async () => {
  query.mockImplementation(({ sql }) => {
    if (sql.startsWith("insert into `rptrecord`")) throw new Error("detail failed");
    return sql.startsWith("select") ? [[]] : [{ insertId: 42 }];
  });
  await expect(processMail(event)).rejects.toMatchObject({ cause: new Error("detail failed") });
  expect(statements()).toEqual(["select", "begin", "insert", "insert", "rollback"]);
  expect(release).toHaveBeenCalledOnce();
  query.mockClear().mockImplementation(({ sql }) => sql.startsWith("select") ? [[]] : [{ insertId: 43 }]);
  await processMail(event);
  expect(statements()).toEqual(["select", "begin", "insert", "insert", "commit"]);
  expect(query.mock.calls[3]?.[1]).toContain(43);
  expect(release).toHaveBeenCalledTimes(2);
});
