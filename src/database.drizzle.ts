import { drizzle } from "drizzle-orm/mysql2";
import { createPool } from "mysql2/promise";

import * as schema from "./schema.js";

const poolConnection = createPool({
  connectionLimit: 10,
  database: "dmarc",
  host: process.env.DB_HOST,
  password: process.env.DB_PASS,
  ssl: { rejectUnauthorized: true, verifyIdentity: true },
  user: process.env.DB_USER,
});

export const pool = drizzle(poolConnection, { mode: "default", schema });
