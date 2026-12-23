import { and, eq, sql } from "drizzle-orm";
// This is actually a package name
// eslint-disable-next-line n/no-missing-import
import ipaddr from "ipaddr.js";

import { getStringFromS3 } from "./aws.s3.js";
import { compressString, gunzipFile, unzipFile } from "./compression.js";
import { pool as database } from "./database.drizzle.js";
import { parseEmail, parseLegacyReportKey, parseXml, reportKey } from "./parser.js";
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
    record: DmarcRecord | DmarcRecord[];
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
    dkim?: Repeated<AuthResult<DkimResult> & { selector?: string }>;
    spf?: Repeated<AuthResult<SpfResult>>;
  };
  identifiers: {
    header_from: string;
  };
  row: {
    count: number;
    policy_evaluated: {
      disposition?: Disposition;
      dkim?: DkimAlignment;
      reason?: Repeated<{ type: string }>;
      spf?: SpfAlignment;
    };
    source_ip: string;
  };
}
type Repeated<T> = T | T[];
type SpfAlignment = (typeof rptrecord.spf_align.enumValues)[number];
type SpfResult = (typeof rptrecord.spfresult.enumValues)[number];

const matchesReportKey = ([domain, org, id]: ReturnType<typeof reportKey>) =>
  and(eq(report.domain, domain), eq(report.org, org), eq(report.reportid, id));

const isSameReportKey = (key: ReturnType<typeof reportKey>, [domain, org, id]: ReturnType<typeof reportKey>) =>
  key[0] === domain && key[1] === org && key[2] === id;

export const checkIfAlreadyStored = async (feedback: DmarcFeedback["feedback"]): Promise<boolean> => {
  const result = await database
    .select({ serial: report.serial })
    .from(report)
    .where(matchesReportKey(reportKey(feedback)));

  return result.length > 0;
};

async function isStoredUnderLegacyKey(feedback: DmarcFeedback["feedback"], xml: string): Promise<boolean> {
  const exact = reportKey(feedback);
  const legacy = parseLegacyReportKey(xml);
  if (isSameReportKey(legacy, exact)) return false;

  const [candidate, extra] = await database
    .select({ domain: report.domain, org: report.org, rawXml: report.raw_xml, reportid: report.reportid })
    .from(report)
    .where(matchesReportKey(legacy))
    .limit(2);
  if (!candidate) return false;

  try {
    if (extra || !candidate.rawXml) throw new Error("Missing or ambiguous raw XML");
    const compressed = Buffer.from(candidate.rawXml, "base64");
    if (compressed.toString("base64") !== candidate.rawXml) throw new Error("Invalid base64");
    const storedXml = await gunzipFile(compressed);
    const stored = reportKey(parseXml(storedXml, true).feedback);
    if (stored.some((part) => typeof part !== "string" || !part)) throw new Error("Invalid stored report key");
    const rowKey = [candidate.domain, candidate.org, candidate.reportid] as const;
    if (!isSameReportKey(parseLegacyReportKey(storedXml), rowKey)) {
      throw new Error("Stored XML does not match the legacy key");
    }
    // SQL already matched uncoerced fields using the database collation.
    return stored.every((part, i) => part === exact[i] || (part === rowKey[i] && exact[i] === legacy[i]));
  } catch {
    throw new Error("Cannot verify legacy DMARC report identity");
  }
}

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
function joinReaderEntries(entries: (string | undefined)[]): string | null {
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
function summarize<T extends string>(checks: Repeated<AuthResult<T>> | undefined, values: readonly T[]) {
  const entries = [checks ?? []].flat();
  const results = new Set<string | undefined>(entries.map((entry) => entry.result));
  const unanimous = results.size === 1 ? entries[0]?.result : undefined;
  const result = results.has("pass") ? "pass" : unanimous;
  return {
    domain: joinReaderEntries(entries.map((entry) => entry.domain)),
    result: values.find((choice) => choice === result) ?? "unknown",
  } as const;
}

export const processRecords = async (
  reportSerial: number,
  records: DmarcFeedback["feedback"],
  tx: Pick<typeof database, "insert">,
): Promise<void> => {
  const rows = [records.record].flat().map(({ auth_results, identifiers, row }) => {
    const policy = row.policy_evaluated;
    const dkim = summarize(auth_results.dkim, rptrecord.dkimresult.enumValues);
    const spf = summarize(auth_results.spf, rptrecord.spfresult.enumValues);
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
      reason: joinReaderEntries([policy.reason ?? []].flat().map(({ type }) => type)),
      serial: reportSerial,
      spf_align: rptrecord.spf_align.enumValues.find((v) => v === policy.spf) ?? "unknown" as const,
      spfdomain: spf.domain,
      spfresult: spf.result,
    };
  });
  await tx.insert(rptrecord).values(rows);
};

async function importReport(xml: string) {
  const { feedback } = parseXml(xml);
  try {
    if (await checkIfAlreadyStored(feedback) || await isStoredUnderLegacyKey(feedback, xml)) return;
    await database.transaction(async (tx) => {
      const reportSerial = await storeReportInDatabase(feedback, xml, tx);
      await processRecords(reportSerial, feedback, tx);
    });
  } catch {
    // Drizzle errors include bound report data. Never attach the original error to Lambda logs.
    throw new Error("DMARC database operation failed");
  }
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
