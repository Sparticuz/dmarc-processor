import { readFile } from "node:fs/promises";
import { gunzipSync, gzipSync } from "node:zlib";
import { beforeEach, expect, expectTypeOf, test, vi } from "vitest";

import { getStringFromS3 } from "../src/aws.s3.js";
import { unzipFile } from "../src/compression.js";
import processMail from "../src/index.js";
import { parseEmail, parseXml } from "../src/parser.js";

const { getConnection, query, release } = vi.hoisted(() => ({
  getConnection: vi.fn(),
  query: vi.fn<({ sql }: { sql: string }, parameters: unknown[]) => unknown>(),
  release: vi.fn(),
}));

vi.mock("../src/aws.s3.js", () => ({ getStringFromS3: vi.fn() }));
vi.mock("mysql2/promise", () => ({
  createPool: () => ({
    getConnection,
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
  getConnection.mockResolvedValue({ query, release });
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

test("commits both reports when a ZIP follows a gzip attachment", async () => {
  const parts = ["Content-Type: multipart/mixed; boundary=fixture", ""];
  const fixtures = await Promise.all([
    readFile("test/payloads/gzipMime", "utf8"),
    readFile("test/payloads/zipMime", "utf8"),
  ]);
  for (const fixture of fixtures) {
    const mail = await parseEmail(fixture);
    for (const attachment of mail.attachments) {
      parts.push("--fixture", `Content-Type: ${attachment.contentType}`,
        "Content-Disposition: attachment", "Content-Transfer-Encoding: base64", "",
        attachment.content.toString("base64"));
    }
  }
  parts.push("--fixture--", "");
  vi.mocked(getStringFromS3).mockResolvedValue(parts.join("\r\n"));
  await processMail(event);
  const headers = query.mock.calls.filter(([{ sql }]) => sql.startsWith("insert into `report`"));
  expect(headers.map(([, values]) => values)).toEqual([
    expect.arrayContaining(["Yahoo"]), expect.arrayContaining(["google.com"]),
  ]);
  expect(statements().filter((statement) => statement === "commit")).toHaveLength(2);
});

test("unpacks ZIP files without returning directory entries", async () => {
  // ZIP with an explicit test/ directory followed by a file containing <feedback/>.
  const archive = Buffer.from(
    "UEsDBAoAAAAAAIlql10AAAAAAAAAAAAAAAAFAAAAdGVzdC9QSwMELQAIAAgAOGuXXQAAAAD/////////" +
    "/wEAFAAtAQAQAAAAAAAAAAAAAAAAAAAAAACzSUtNTUlKTM7WtwMAUEsHCIS3CjsNAAAAAAAAAAsAAAAA" +
    "AAAAUEsBAh4DCgAAAAAAiWqXXQAAAAAAAAAAAAAAAAUAAAAAAAAAAAAQAO1BAAAAAHRlc3QvUEsBAh4D" +
    "LQAIAAgAOGuXXYS3CjsNAAAACwAAAAEAAAAAAAAAAQAAALARIwAAAC1QSwUGAAAAAAIAAgBiAAAAewAA" +
    "AAAA", "base64",
  );
  await expect(unzipFile(archive)).resolves.toEqual(["<feedback/>"]);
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

test("parses single records, checks and reasons as arrays but keeps alignment scalar", () => {
  const { feedback } = parseXml(`<feedback><record>
    <row><policy_evaluated><dkim>fail</dkim><spf>pass</spf><reason><type>forwarded</type></reason></policy_evaluated></row>
    <auth_results><dkim><result>pass</result></dkim><spf><result>pass</result></spf></auth_results>
  </record></feedback>`);
  expect(feedback.record).toEqual([{
    auth_results: { dkim: [{ result: "pass" }], spf: [{ result: "pass" }] },
    row: { policy_evaluated: { dkim: "fail", reason: [{ type: "forwarded" }], spf: "pass" } },
  }]);
});

test("models policy dispositions as database strings, not numeric enums", () => {
  type Records = ReturnType<typeof parseXml>["feedback"]["record"];
  type Row = Records[number]["row"];
  expectTypeOf<NonNullable<Row["policy_evaluated"]["disposition"]>>()
    .toEqualTypeOf<"none" | "quarantine" | "reject" | "unknown">();
});

test("keeps leading zeroes in opaque report IDs", () => {
  const { feedback } = parseXml("<feedback><report_metadata><report_id>000123</report_id></report_metadata></feedback>");
  expect(feedback.report_metadata.report_id).toBe("000123");
});

test.each([
  ["select", "ER_ACCESS_DENIED_ERROR", "lookup failed: ER_ACCESS_DENIED_ERROR"],
  ["select", "ER_SECURE_TRANSPORT_REQUIRED", "connection failed: ER_SECURE_TRANSPORT_REQUIRED"],
  ["insert into `report`", "ER_DUP_ENTRY", "report insertion failed: ER_DUP_ENTRY"],
  ["insert into `rptrecord`", "ER_DATA_TOO_LONG", "record insertion failed: ER_DATA_TOO_LONG"],
  ["begin", "ER_LOCK_WAIT_TIMEOUT", "begin failed: ER_LOCK_WAIT_TIMEOUT"],
  ["commit", "ECONNRESET", "commit failed: ECONNRESET"],
  ["rollback", "ECONNRESET", "rollback failed: ECONNRESET"],
  ["select", "ER_PRIVATE_REPORT_DATA", "lookup failed: UNKNOWN"],
])("redacts %s errors with code %s at the Lambda boundary", async (prefix, code, expected) => {
  query.mockImplementation(({ sql }) => {
    if (prefix === "rollback" && sql.startsWith("insert")) throw new Error("private write failure");
    if (sql.startsWith(prefix)) throw Object.assign(new Error("private database details"), { code, sql });
    return sql.startsWith("select") ? [[]] : [{ insertId: 42 }];
  });
  const failure = processMail(event);
  await expect(failure).rejects.toHaveProperty("message", `DMARC database ${expected}`);
  await expect(failure).rejects.not.toHaveProperty("cause");
  await expect(failure).rejects.not.toHaveProperty("params");
  await expect(failure).rejects.not.toHaveProperty("query");
  await expect(failure).rejects.not.toHaveProperty("sql");
});

test("sanitizes direct pool connection failures", async () => {
  getConnection.mockRejectedValueOnce(Object.assign(new Error("private host"), { code: "ECONNREFUSED" }));
  await expect(processMail(event)).rejects.toHaveProperty("message", "DMARC database connection failed: ECONNREFUSED");
  expect(statements()).toEqual(["select"]);
});

test("rolls back a failed detail write and commits the report on retry", async () => {
  query.mockImplementation(({ sql }) => {
    if (sql.startsWith("insert into `rptrecord`")) throw new Error("detail failed");
    return sql.startsWith("select") ? [[]] : [{ insertId: 42 }];
  });
  await expect(processMail(event)).rejects.toThrow("DMARC database record insertion failed: UNKNOWN");
  expect(statements()).toEqual(["select", "begin", "insert", "insert", "rollback"]);
  expect(release).toHaveBeenCalledOnce();
  query.mockClear().mockImplementation(({ sql }) => sql.startsWith("select") ? [[]] : [{ insertId: 43 }]);
  await processMail(event);
  expect(statements()).toEqual(["select", "begin", "insert", "insert", "commit"]);
  expect(query.mock.calls[3]?.[1]).toContain(43);
  expect(release).toHaveBeenCalledTimes(2);
});

// Storage contract: techsneeze/dmarcts-report-parser and dmarcts-report-viewer.
test.each([
  ["ordinary", false],
  ["overflowing", true],
])("stores reader-compatible values and full XML for %s result lists", async (_, overflow) => {
  const a = `${"a".repeat(63)}.${"a".repeat(63)}`;
  const b = `𠮷${"b".repeat(62)}.${"b".repeat(63)}`;
  const forwarded = Array.from<string>({ length: overflow ? 25 : 1 }).fill("forwarded");
  const reasons = [...forwarded, "local_policy", ...(overflow ? ["other"] : [])];
  query.mockImplementation(({ sql }, parameters) => {
    if (sql.startsWith("insert into `rptrecord`")) {
      for (const [column, value] of [["dkimdomain", parameters[2]], ["reason", parameters[7]], ["spfdomain", parameters[10]]] as const) {
        // eslint-disable-next-line @typescript-eslint/no-misused-spread -- VARCHAR counts code points.
        if (typeof value === "string" && [...value].length > 255) {
          throw new Error(`Data too long for column '${column}'`);
        }
      }
    }
    return sql.startsWith("select") ? [[]] : [{ insertId: 42 }];
  });
  const xml = `<feedback>
    <report_metadata><org_name>Example</org_name><report_id>000123</report_id>
      <date_range><begin>1704067200</begin><end>1704153599</end></date_range></report_metadata>
    <policy_published><domain>example.org</domain><p>reject</p></policy_published>
    <record><row><source_ip>2001:db8::1</source_ip><count>17</count>
      <policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf>
        ${reasons.map((type) => `<reason><type>${type}</type></reason>`).join("")}
      </policy_evaluated></row><identifiers><header_from>example.org</header_from></identifiers>
      <auth_results>
        ${overflow ? `<dkim><domain>${a}</domain><result>fail</result></dkim>` : ""}
        <dkim><domain>${overflow ? b : "a.example"}</domain><result>fail</result></dkim>
        <dkim><domain>b.example</domain><result>pass</result></dkim>
        ${overflow ? `<spf><domain>${b}</domain><result>fail</result></spf>` : ""}
        <spf><domain>${overflow ? a : "c.example"}</domain><result>fail</result></spf>
        <spf><domain>d.example</domain><result>softfail</result></spf>
      </auth_results></record></feedback>`;
  vi.mocked(getStringFromS3).mockResolvedValue([
    "Content-Type: application/gzip", "Content-Disposition: attachment; filename=report.gz",
    "Content-Transfer-Encoding: base64", "", gzipSync(xml).toString("base64"),
  ].join("\r\n"));
  await processMail(event);
  const [header, detail] = query.mock.calls.slice(2);
  expect(header?.[1]).toContain("000123");
  const encoded = header?.[1].find((v) => typeof v === "string" && v.startsWith("H4sI"));
  expect(gunzipSync(Buffer.from(String(encoded), "base64")).toString()).toBe(xml);
  expect(detail?.[0].sql).toContain("INET6_ATON(?)");
  expect(detail?.[1]).toEqual([
    "none", "fail", overflow ? `${a}/${b}` : "a.example/b.example", "pass", "example.org", "2001:db8::1", 17,
    [...forwarded, overflow ? "other" : "local_policy"].join("/"),
    42, "fail", overflow ? `${b}/${a}` : "c.example/d.example", "unknown",
  ]);
  expect(statements()).toEqual(["select", "begin", "insert", "insert", "commit"]);
});
