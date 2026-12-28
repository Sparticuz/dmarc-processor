import { and, DrizzleQueryError, eq, sql } from "drizzle-orm";
// This is actually a package name
// eslint-disable-next-line n/no-missing-import
import ipaddr from "ipaddr.js";

import { getStringFromS3 } from "./aws.s3.js";
import { compressString, gunzipFile, unzipFile } from "./compression.js";
import { pool as database } from "./database.drizzle.js";
import { parseEmail, parseXml } from "./parser.js";
import { report, rptrecord } from "./schema.js";

export interface DmarcFeedback {
  feedback: {
    policy_published: {
      // eslint-disable-next-line @typescript-eslint/no-redundant-type-constituents
      adkim: "r" | string;
      // eslint-disable-next-line @typescript-eslint/no-redundant-type-constituents
      aspf: "r" | string;
      domain: string;
      p: string;
      pct: number;
      sp: string;
    };
    record: DmarcRecord[];
    report_metadata: {
      date_range: {
        begin: number;
        end: number;
      };
      email: string;
      extra_contact_info: string;
      org_name: string;
      report_id: string;
    };
  };
}

interface AuthResult<T extends string> {
  domain?: string;
  result?: T;
}

type Disposition = (typeof rptrecord.disposition.enumValues)[number];

type DkimAlignment = (typeof rptrecord.dkim_align.enumValues)[number];
type DkimResult = (typeof rptrecord.dkimresult.enumValues)[number];
interface DmarcRecord {
  auth_results: {
    dkim?: (AuthResult<DkimResult> & { selector?: string })[];
    spf?: AuthResult<SpfResult>[];
  };
  identifiers: {
    header_from: string;
  };
  row: {
    count: number;
    policy_evaluated: {
      disposition?: Disposition;
      dkim?: DkimAlignment;
      reason?: { type: string }[];
      spf?: SpfAlignment;
    };
    source_ip: string;
  };
}
type SpfAlignment = (typeof rptrecord.spf_align.enumValues)[number];
type SpfResult = (typeof rptrecord.spfresult.enumValues)[number];

export const checkIfAlreadyStored = async (
  { policy_published, report_metadata }: DmarcFeedback["feedback"],
): Promise<boolean> => {
  const result = await database
    .select({ serial: report.serial })
    .from(report)
    .where(and(
      eq(report.domain, policy_published.domain),
      eq(report.org, report_metadata.org_name),
      eq(report.reportid, report_metadata.report_id),
    ));

  return result.length > 0;
};

export const storeReportInDatabase = async (
  record: DmarcFeedback["feedback"],
  xml: string,
  tx: Pick<typeof database, "insert">,
): Promise<number> => {
  const [results] = await tx.insert(report).values({
    domain: record.policy_published.domain,
    email: record.report_metadata.email,
    extra_contact_info: record.report_metadata.extra_contact_info,
    maxdate: new Date(record.report_metadata.date_range.end * 1000),
    mindate: new Date(record.report_metadata.date_range.begin * 1000),
    org: record.report_metadata.org_name,
    policy_adkim: record.policy_published.adkim,
    policy_aspf: record.policy_published.aspf,
    policy_p: record.policy_published.p,
    policy_pct: record.policy_published.pct,
    policy_sp: record.policy_published.sp,
    raw_xml: await compressString(xml),
    reportid: record.report_metadata.report_id,
  });

  return results.insertId;
};

// The reader's VARCHAR(255) summaries are bounded; raw_xml retains every entry.
function joinWithinLimit(entries: (string | undefined)[]): string | null {
  let joined = "";
  let remaining = 255;
  for (const entry of entries) {
    if (!entry) continue;
    const part = `${joined ? "/" : ""}${entry}`;
    // eslint-disable-next-line @typescript-eslint/no-misused-spread -- VARCHAR counts code points.
    const length = [...part].length;
    if (length > remaining) continue;
    joined += part;
    remaining -= length;
  }
  return joined || null;
}

// dmarcts stores slash-separated domains and one result per mechanism.
function summarizeAuthResults<T extends string>(entries: AuthResult<T>[] = [], values: readonly T[]) {
  const results = new Set<string | undefined>(entries.map((entry) => entry.result));
  const unanimous = results.size === 1 ? entries[0]?.result : undefined;
  const result = results.has("pass") ? "pass" : unanimous;
  return {
    domain: joinWithinLimit(entries.map((entry) => entry.domain)),
    result: values.find((choice) => choice === result) ?? "unknown",
  } as const;
}

export const processRecords = async (
  reportSerial: number,
  records: DmarcFeedback["feedback"],
  tx: Pick<typeof database, "insert">,
): Promise<void> => {
  const rows = records.record.map(({ auth_results, identifiers, row }) => {
    const policy = row.policy_evaluated;
    const dkim = summarizeAuthResults(auth_results.dkim, rptrecord.dkimresult.enumValues);
    const spf = summarizeAuthResults(auth_results.spf, rptrecord.spfresult.enumValues);
    const ipv4 = ipaddr.parse(row.source_ip).kind() === "ipv4";
    return {
      disposition: rptrecord.disposition.enumValues.find((v) => v === policy.disposition) ?? "unknown" as const,
      dkim_align: rptrecord.dkim_align.enumValues.find((v) => v === policy.dkim) ?? "unknown" as const,
      dkimdomain: dkim.domain,
      dkimresult: dkim.result,
      identifier_hfrom: identifiers.header_from,
      ip: ipv4 ? sql`INET_ATON(${row.source_ip})` : undefined,
      ip6: ipv4 ? undefined : sql`INET6_ATON(${row.source_ip})`,
      rcount: row.count,
      reason: joinWithinLimit((policy.reason ?? []).map(({ type }) => type)),
      serial: reportSerial,
      spf_align: rptrecord.spf_align.enumValues.find((v) => v === policy.spf) ?? "unknown" as const,
      spfdomain: spf.domain,
      spfresult: spf.result,
    };
  });
  await tx.insert(rptrecord).values(rows);
};

// Never log driver messages, SQL, parameters or arbitrary error codes.
const safeDatabaseCodes = new Set([
  "CERT_HAS_EXPIRED", "ECONNREFUSED", "ECONNRESET", "ENOTFOUND", "ER_ACCESS_DENIED_ERROR",
  "ER_BAD_DB_ERROR", "ER_BAD_FIELD_ERROR", "ER_BAD_NULL_ERROR", "ER_CON_COUNT_ERROR",
  "ER_DATA_TOO_LONG", "ER_DUP_ENTRY", "ER_LOCK_DEADLOCK", "ER_LOCK_WAIT_TIMEOUT",
  "ER_NO_SUCH_TABLE", "ER_SECURE_TRANSPORT_REQUIRED", "ERR_TLS_CERT_ALTNAME_INVALID",
  "ETIMEDOUT", "HANDSHAKE_SSL_ERROR", "PROTOCOL_CONNECTION_LOST",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
]);

async function importReport(xml: string) {
  const { feedback } = parseXml(xml);
  let operation = "lookup";
  try {
    if (await checkIfAlreadyStored(feedback)) return;
    operation = "connection";
    await database.transaction(async (tx) => {
      operation = "report insertion";
      const reportSerial = await storeReportInDatabase(feedback, xml, tx);
      operation = "record insertion";
      await processRecords(reportSerial, feedback, tx);
      operation = "commit";
    });
  } catch (error) {
    throw sanitizedDatabaseError(operation, error);
  }
}

function sanitizedDatabaseError(operation: string, error: unknown) {
  const driver = error instanceof DrizzleQueryError ? error.cause : error;
  const code = driver instanceof Error && "code" in driver ? driver.code : undefined;
  const safeCode = typeof code === "string" && safeDatabaseCodes.has(code) ? code : "UNKNOWN";
  const query = error instanceof DrizzleQueryError ? error.query : undefined;
  if (query === "begin" || query === "rollback") operation = query;
  if (safeCode === "ER_SECURE_TRANSPORT_REQUIRED") operation = "connection";
  return new Error(`DMARC database ${operation} failed: ${safeCode}`);
}

/* c8 ignore start */
const index = async (event: AWSLambda.S3Event): Promise<void> => {
  console.log(JSON.stringify(event));
  for (const record of event.Records) {
    // record

    // First, Get the attachment
    const email = await getStringFromS3(
      record.s3.bucket.name,
      record.s3.object.key,
    );

    // Parse the email
    const parsedMessage = await parseEmail(email);

    const xml: string[] = [];
    // Process the attachments, get a string returned
    for (const attachment of parsedMessage.attachments) {
      if (
        attachment.contentType === "application/gzip" ||
        attachment.contentType === "application/x-gzip"
      ) {
        // gz files
        xml.push(await gunzipFile(attachment.content));
      } else if (
        attachment.contentType === "application/zip" ||
        attachment.contentType === "application/x-zip-compressed"
      ) {
        // zip files
        const entries = await unzipFile(attachment.content);
        for (const singleXml of entries) {
          xml.push(singleXml);
        }
      } else {
        throw new Error(`Invalid Content Type: ${attachment.contentType}`);
      }
    }

    for (const singleXml of xml) {
      await importReport(singleXml);
    }
  }
};
export default index;
/* c8 ignore end */
