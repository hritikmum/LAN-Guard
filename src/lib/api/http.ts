export class ApiError extends Error {
  status: number | null;
  constructor(message: string, status: number | null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/** Accept both raw JSON and `{ data: ... }` envelopes from the backend. */
function unwrap<T>(json: unknown): T {
  if (json && typeof json === "object" && !Array.isArray(json) && "data" in json) {
    return (json as { data: T }).data;
  }
  return json as T;
}

export async function apiRequest<T>(
  baseUrl: string,
  path: string,
  init: RequestInit = {},
  timeoutMs = 6000,
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${baseUrl}${path}`, {
      ...init,
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        ...(init.body ? { "Content-Type": "application/json" } : {}),
        ...init.headers,
      },
    });
    if (!res.ok) {
      let detail = res.statusText;
      try {
        const body = await res.json();
        detail = body?.detail ?? body?.error ?? body?.message ?? detail;
      } catch {
        /* non-JSON error body */
      }
      throw new ApiError(`${res.status} ${detail}`, res.status);
    }
    if (res.status === 204) return undefined as T;
    return unwrap<T>(await res.json());
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiError(`Request timed out after ${timeoutMs / 1000}s`, null);
    }
    throw new ApiError("Backend unreachable (network error or CORS)", null);
  } finally {
    clearTimeout(timer);
  }
}
