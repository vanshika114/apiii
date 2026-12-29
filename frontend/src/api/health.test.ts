import { describe, expect, it } from "vitest";

import { HealthRequestError, parseHealthResponse } from "./health.ts";

describe("parseHealthResponse", () => {
  it("accepts a complete health payload", () => {
    expect(
      parseHealthResponse({
        status: "healthy",
        application: "API Sentinel",
        version: "0.1.0",
        database: "connected",
      }),
    ).toEqual({
      status: "healthy",
      application: "API Sentinel",
      version: "0.1.0",
      database: "connected",
    });
  });

  it("rejects a payload that is not an object", () => {
    expect(() => parseHealthResponse("healthy")).toThrow(HealthRequestError);
  });

  it("rejects an unknown status", () => {
    expect(() =>
      parseHealthResponse({
        status: "degraded",
        application: "API Sentinel",
        version: "0.1.0",
        database: "connected",
      }),
    ).toThrow(/status/);
  });

  it("rejects an empty version", () => {
    expect(() =>
      parseHealthResponse({
        status: "unhealthy",
        application: "API Sentinel",
        version: "  ",
        database: "unavailable",
      }),
    ).toThrow(/version/);
  });
});
