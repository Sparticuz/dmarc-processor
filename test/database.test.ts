import { createConnection, createPool } from "mysql2/promise";
import { afterEach, expect, test, vi } from "vitest";

vi.mock("drizzle-orm/mysql2", () => ({ drizzle: vi.fn() }));
vi.mock("mysql2/promise", () => ({
  createConnection: vi.fn(() => ({})),
  createPool: vi.fn(() => ({})),
}));

afterEach(() => vi.unstubAllEnvs());

test("requires certificate and endpoint identity verification on the only pool", async () => {
  const host = "dmarc.example.invalid";
  vi.stubEnv("DB_HOST", host);
  vi.stubEnv("DB_USER", "test-user");
  vi.stubEnv("DB_PASS", "test-password");

  await import("../src/database.drizzle.js");

  expect(createPool).toHaveBeenCalledExactlyOnceWith(
    expect.objectContaining({
      host,
      ssl: { rejectUnauthorized: true, verifyIdentity: true },
    }),
  );
  expect(createConnection).not.toHaveBeenCalled();
});
