const TOKEN_STORAGE_KEY = 'leaklock_auth_token';

function readStoredToken(): string | null {
  try {
    const val = window.localStorage.getItem(TOKEN_STORAGE_KEY);
    return val && val.trim() ? val.trim() : null;
  } catch {
    return null;
  }
}

let memoryAuthToken: string | null = typeof window !== 'undefined' ? readStoredToken() : null;

export function setAuthToken(token: string | null) {
  memoryAuthToken = token ? token.trim() : null;
  try {
    if (memoryAuthToken) {
      window.localStorage.setItem(TOKEN_STORAGE_KEY, memoryAuthToken);
    } else {
      window.localStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage quota or sandbox restrictions
  }
}

export function getAuthToken(): string | null {
  return memoryAuthToken;
}

export function toBase64Utf8(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function encodeJsonBody(payload: Record<string, unknown>): string {
  return JSON.stringify({
    encodedPayload: toBase64Utf8(JSON.stringify(payload)),
  });
}

export function formatDpValue(value: number, unit?: string): string {
  if (unit === 'INR') {
    return `₹${Number(value).toLocaleString('en-IN')}`;
  }
  return `${Number(value).toLocaleString('en-US')}${unit ? ` ${unit}` : ''}`;
}

export class ApiError extends Error {
  status: number;
  payload: unknown;

  constructor(message: string, status: number, payload: unknown) {
    super(message);
    this.status = status;
    this.payload = payload;
  }
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (memoryAuthToken) {
    headers.set('Authorization', `Bearer ${memoryAuthToken}`);
  }

  const res = await fetch(path, {
    ...options,
    headers,
    credentials: 'same-origin',
  });

  const text = await res.text();
  let data: Record<string, unknown> | null = null;
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    if (res.status === 403 && !data) {
      const method = (options.method || 'GET').toUpperCase();
      const cleanPath = path.split('?')[0];
      throw new ApiError(
        `Gateway blocked ${method} ${cleanPath} (403). Reload the preview page and sign in again.`,
        res.status,
        null
      );
    }

    const msg =
      (data && typeof data.error === 'string' && data.error) ||
      (data && typeof data.blockReason === 'string' && data.blockReason) ||
      `Request failed (${res.status}).`;
    throw new ApiError(msg, res.status, data);
  }

  return (data ?? {}) as T;
}
