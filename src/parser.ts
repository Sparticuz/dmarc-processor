import { XMLParser } from "fast-xml-parser";
import { simpleParser } from "mailparser";

import { type DmarcFeedback } from "./index.js";

const xmlparser = new XMLParser({
  // Returning null disables numeric coercion for these parts of the report key.
  tagValueProcessor: (name, value) => ["domain", "org_name", "report_id"].includes(name) ? null : value,
});

export const parseEmail = async (mime: string) => simpleParser(mime, {});
export const parseXml = (xmlString: string): DmarcFeedback =>
  xmlparser.parse(xmlString) as DmarcFeedback;
