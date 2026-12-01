/**
 * Typed API client stub. Only public config here: never put secrets or
 * AI-provider keys in the client.
 */
export const API_URL: string = (
  process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:4000"
).replace(/\/+$/, "");

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export interface HealthResponse {
  status: string;
}

// shortcut: response bodies are cast, not validated; add runtime validation
// (e.g. zod) once the OpenAPI contract from spec 02 is available.
export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, {
    ...init,
    headers: { Accept: "application/json", ...init?.headers },
  });
  if (!res.ok) throw new ApiError(res.status, `API ${res.status} on ${path}`);
  return (await res.json()) as T;
}

export const api = {
  health: () => apiFetch<HealthResponse>("/health"),
};
