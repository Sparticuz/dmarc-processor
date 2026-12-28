import { XMLParser } from "fast-xml-parser";
import { simpleParser } from "mailparser";

import { type DmarcFeedback } from "./index.js";

const arrayPaths = new Set([
  "feedback.record",
  "feedback.record.auth_results.dkim",
  "feedback.record.auth_results.spf",
  "feedback.record.row.policy_evaluated.reason",
]);

const xmlparser = new XMLParser({
  isArray: (_, path) => typeof path === "string" && arrayPaths.has(path),
  // Returning null disables numeric coercion for these parts of the report key.
  tagValueProcessor: (name, value) => ["domain", "org_name", "report_id"].includes(name) ? null : value,
});

export const parseEmail = async (mime: string) => simpleParser(mime, {});
export const parseXml = (xmlString: string): DmarcFeedback =>
  xmlparser.parse(xmlString) as DmarcFeedback;
