export type ServiceStatus = "healthy" | "unhealthy";
export type DatabaseStatus = "connected" | "unavailable";

export interface HealthResponse {
  status: ServiceStatus;
  application: string;
  version: string;
  database: DatabaseStatus;
}

const SERVICE_STATUSES = ["healthy", "unhealthy"] as const;
const DATABASE_STATUSES = ["connected", "unavailable"] as const;

export class HealthRequestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HealthRequestError";
  }
}

export function apiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL;
  if (typeof configured === "string" && configured.trim().length > 0) {
    return configured.trim().replace(/\/$/, "");
  }
  return "http://127.0.0.1:8000";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readLiteral<T extends string>(
  value: unknown,
  allowed: readonly T[],
  field: string,
): T {
  if (typeof value === "string" && allowed.includes(value as T)) {
    return value as T;
  }
  throw new HealthRequestError(`Health response field "${field}" is invalid`);
}

function readText(value: unknown, field: string): string {
  if (typeof value === "string" && value.trim().length > 0) {
    return value;
  }
  throw new HealthRequestError(`Health response field "${field}" is invalid`);
}

export function parseHealthResponse(payload: unknown): HealthResponse {
  if (!isRecord(payload)) {
    throw new HealthRequestError("Health response was not an object");
  }

  return {
    status: readLiteral(payload.status, SERVICE_STATUSES, "status"),
    application: readText(payload.application, "application"),
    version: readText(payload.version, "version"),
    database: readLiteral(payload.database, DATABASE_STATUSES, "database"),
  };
}

export async function fetchHealth(signal?: AbortSignal): Promise<HealthResponse> {
  let response: Response;
  try {
    response = await fetch(`${apiBaseUrl()}/api/health`, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal,
    });
  } catch (error: unknown) {
    if (error instanceof DOMException && error.name === "AbortError") {
      throw error;
    }
    throw new HealthRequestError("Backend is unreachable");
  }

  let payload: unknown;
  try {
    payload = (await response.json()) as unknown;
  } catch {
    throw new HealthRequestError("Backend returned an unreadable response");
  }

  const health = parseHealthResponse(payload);
  if (!response.ok && response.status !== 503) {
    throw new HealthRequestError(`Backend responded with status ${response.status}`);
  }
  return health;
}
