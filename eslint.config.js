import myConfig from "@sparticuz/eslint-config";
import json from "@sparticuz/eslint-config/json";
import { defineConfig } from "eslint/config";

export default defineConfig(
  {
    ignores: ["dist", "coverage", "node_modules", ".serverless"],
  },
  ...myConfig,
  ...json,
  {
    rules: { "sonarjs/prefer-enum-initializers": "off" },
  },
);
