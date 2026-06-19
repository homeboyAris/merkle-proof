import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Property tests (fast-check) and the differential-fuzz corpus run thousands
    // of cases; the default 5s per-test limit is too tight under CI load.
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
