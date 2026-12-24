import axios, { AxiosError } from "axios";

const TOKEN_KEY = "ct.token";

export const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL ?? "/api/v1",
  timeout: 120_000,
});

let token: string | null = typeof sessionStorage !== "undefined" ? sessionStorage.getItem(TOKEN_KEY) : null;
let onUnauthorized: (() => void) | null = null;

export function setToken(t: string | null) {
  token = t;
  if (t) sessionStorage.setItem(TOKEN_KEY, t);
  else sessionStorage.removeItem(TOKEN_KEY);
}

export function getToken() {
  return token;
}

export function setUnauthorizedHandler(fn: (() => void) | null) {
  onUnauthorized = fn;
}

api.interceptors.request.use((config) => {
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

api.interceptors.response.use(
  (r) => r,
  (error: AxiosError) => {
    // Only end the session if the rejected request carried the *current* token; a late 401 from a
    // request made with a previous (revoked) token must not log out a freshly signed-in user.
    const sent = String(error.config?.headers?.Authorization ?? "");
    if (error.response?.status === 401 && token && sent === `Bearer ${token}`) {
      setToken(null);
      onUnauthorized?.();
    }
    return Promise.reject(error);
  },
);

/** Human-readable message for any API error (never exposes stack traces). */
export function errorMessage(err: unknown, fallback = "Something went wrong"): string {
  if (axios.isAxiosError(err)) {
    const data = err.response?.data as { detail?: unknown; errors?: { loc: string[]; msg: string }[] } | undefined;
    if (data?.errors?.length) {
      return data.errors.map((e) => `${e.loc.filter((l) => l !== "body").join(".")}: ${e.msg}`).join("; ");
    }
    if (typeof data?.detail === "string") return data.detail;
    if (err.response?.status === 429) return "Too many requests — please wait a moment.";
    if (!err.response) return "Cannot reach the CausalTrace API. Is the backend running?";
    return `${fallback} (HTTP ${err.response.status})`;
  }
  return err instanceof Error ? err.message : fallback;
}

export async function downloadFile(url: string, filename: string) {
  const res = await api.get(url.replace(/^\/api\/v1/, ""), { responseType: "blob" });
  const href = URL.createObjectURL(res.data as Blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(href);
}
