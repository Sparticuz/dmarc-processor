import { XMLParser } from "fast-xml-parser";
import { simpleParser } from "mailparser";

import { type DmarcFeedback } from "./index.js";

const xmlparser = new XMLParser({
  // Returning null disables numeric coercion for these parts of the report key.
  tagValueProcessor: (name, value) => ["domain", "org_name", "report_id"].includes(name) ? null : value,
});
const legacyXmlParser = new XMLParser();

export const parseEmail = async (mime: string) => simpleParser(mime, {});
export const parseXml = (xmlString: string, shouldValidate = false): DmarcFeedback =>
  // eslint-disable-next-line @typescript-eslint/no-deprecated -- Use the installed parser's XML validator for legacy raw XML.
  xmlparser.parse(xmlString, shouldValidate) as DmarcFeedback;

export const reportKey = ({ policy_published, report_metadata }: DmarcFeedback["feedback"]) =>
  [policy_published.domain, report_metadata.org_name, report_metadata.report_id] as const;

export function parseLegacyReportKey(xmlString: string): ReturnType<typeof reportKey> {
  const { feedback } = legacyXmlParser.parse(xmlString) as DmarcFeedback;
  const [domain, org, id] = reportKey(feedback);
  return [legacyKeyPart(domain), legacyKeyPart(org), legacyKeyPart(id)];
}

function legacyKeyPart(value: unknown): string {
  // mysql2 sent booleans as SQL literals, which MySQL stores as 1 or 0 in VARCHAR.
  if (typeof value === "boolean") return value ? "1" : "0";
  if (typeof value === "string" || typeof value === "number") return String(value);
  throw new Error("Invalid legacy DMARC report key");
}
