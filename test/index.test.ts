import { readFile } from "node:fs/promises";
import { gunzipSync, gzipSync } from "node:zlib";
import { beforeEach, expect, expectTypeOf, test, vi } from "vitest";

import { getStringFromS3 } from "../src/aws.s3.js";
import { unzipFile } from "../src/compression.js";
import processMail from "../src/index.js";
import { parseEmail, parseXml } from "../src/parser.js";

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

test.each(["select", "insert into `report`"])("redacts %s errors at the Lambda boundary", async (prefix) => {
  query.mockImplementation(({ sql }) => {
    if (sql.startsWith(prefix)) throw new Error("private database details");
    return [[]];
  });
  const failure = processMail(event);
  await expect(failure).rejects.toHaveProperty("message", "DMARC database operation failed");
  await expect(failure).rejects.not.toHaveProperty("cause");
  await expect(failure).rejects.not.toHaveProperty("params");
});

const reportXml = (id: string) => `<feedback>
  <report_metadata><org_name>Example</org_name><report_id>${id}</report_id>
    <date_range><begin>1700000000</begin><end>1700001000</end></date_range>
  </report_metadata>
  <policy_published><domain>example.test</domain></policy_published>
  <record><row><source_ip>192.0.2.1</source_ip><count>1</count>
    <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated>
  </row><identifiers><header_from>example.test</header_from></identifiers>
    <auth_results><spf><domain>example.test</domain><result>pass</result></spf></auth_results>
  </record>
</feedback>`;
const gzipBase64 = (xml: string) => gzipSync(xml).toString("base64");

test.each([
  { incoming: "000123", outcome: "duplicate", stored: gzipBase64(reportXml("000123")) },
  { incoming: "000123", outcome: "insert", stored: gzipBase64(reportXml("123")) },
  { incoming: "000123", outcome: "insert", stored: gzipBase64(reportXml("00123")) },
  { incoming: "000123", outcome: "insert", stored: undefined },
  { incoming: "123", outcome: "insert", stored: undefined },
  { incoming: "0x7b", outcome: "duplicate", stored: gzipBase64(reportXml("0x7b")) },
  { incoming: "000123", outcome: "reject", stored: null },
  { incoming: "000123", outcome: "reject", stored: "not gzip" },
  { incoming: "000123", outcome: "reject", stored: gzipBase64(reportXml("000123").replace("</feedback>", "")) },
  { incoming: "000123", outcome: "reject", stored: gzipBase64(reportXml("456")) },
])("handles legacy key for $incoming as $outcome (%#)", async ({ incoming, outcome, stored }) => {
  vi.mocked(getStringFromS3).mockResolvedValue([
    "Content-Type: application/gzip",
    "Content-Disposition: attachment; filename=report.xml.gz",
    "Content-Transfer-Encoding: base64",
    "",
    gzipBase64(reportXml(incoming)),
  ].join("\r\n"));
  query.mockImplementation(({ sql }, parameters) => {
    if (!sql.startsWith("select")) return [{ insertId: 42 }];
    return [stored !== undefined && parameters[2] === "123" ? [["example.test", "Example", stored, "123"]] : []];
  });

  const result = await Promise.allSettled([processMail(event)]);
  expect(result).toEqual(outcome === "reject"
    ? [{ reason: new Error("DMARC database operation failed"), status: "rejected" }]
    : [{ status: "fulfilled", value: undefined }]);
  const lookups = query.mock.calls.filter(([{ sql }]) => sql.startsWith("select"));
  const fallback = incoming === "123" ? [] : [["example.test", "Example", "123", 2]];
  expect(lookups.map(([, parameters]) => parameters)).toEqual([["example.test", "Example", incoming], ...fallback]);
  expect(lookups.slice(1).every(([{ sql }]) => sql.includes("`raw_xml`, `reportid` from") && reportKey.test(sql))).toBe(true);
  expect(statements().slice(lookups.length)).toEqual(outcome === "insert" ? ["begin", "insert", "insert", "commit"] : []);
  const header = query.mock.calls.find(([{ sql }]) => sql.startsWith("insert into `report`"));
  expect(header?.[1].includes(incoming) ?? false).toBe(outcome === "insert");
});

test.each(["123", "000123"])("respects database organization matching for legacy ID %s", async (id) => {
  vi.mocked(getStringFromS3).mockResolvedValue([
    "Content-Type: application/gzip", "Content-Disposition: attachment; filename=report.xml.gz",
    "Content-Transfer-Encoding: base64", "", gzipBase64(reportXml("000123").replace("Example", "example")),
  ].join("\r\n"));
  query.mockImplementation(({ sql }, parameters) => {
    if (!sql.startsWith("select")) return [{ insertId: 42 }];
    return [parameters[2] === "123" ? [["example.test", "Example", gzipBase64(reportXml(id)), "123"]] : []];
  });
  await processMail(event);
  expect(statements().includes("commit")).toBe(id === "123");
});

test("rolls back a failed detail write and commits the report on retry", async () => {
  query.mockImplementation(({ sql }) => {
    if (sql.startsWith("insert into `rptrecord`")) throw new Error("detail failed");
    return sql.startsWith("select") ? [[]] : [{ insertId: 42 }];
  });
  await expect(processMail(event)).rejects.toThrow("DMARC database operation failed");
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
  const [header, detail] = query.mock.calls.slice(3);
  expect(header?.[1]).toContain("000123");
  const encoded = header?.[1].find((v) => typeof v === "string" && v.startsWith("H4sI"));
  expect(gunzipSync(Buffer.from(String(encoded), "base64")).toString()).toBe(xml);
  expect(detail?.[0].sql).toContain("INET6_ATON(?)");
  expect(detail?.[1]).toEqual([
    "none", "fail", overflow ? `${a}/${b}` : "a.example/b.example", "pass", "example.org", "2001:db8::1", 17,
    [...forwarded, overflow ? "other" : "local_policy"].join("/"),
    42, "fail", overflow ? `${b}/${a}` : "c.example/d.example", "unknown",
  ]);
  expect(statements()).toEqual(["select", "select", "begin", "insert", "insert", "commit"]);
});
