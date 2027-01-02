// Thin client for the monaitoring API. Actions need the admin token (kept in this browser
// only) or an identity from a trusted reverse proxy. Reads are open, or need the session
// cookie (session.ts).

const TOKEN_KEY = "monaitoring.admin-token";

export function getToken(): string {
  return localStorage.getItem(TOKEN_KEY) ?? "";
}

export function setToken(token: string) {
  if (token) localStorage.setItem(TOKEN_KEY, token.trim());
  else localStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
    /** The form field the refusal is about, when the API names one. */
    public field?: string,
  ) {
    super(message);
  }
}

let needLogin = () => {};

/** `fn` is called when monaitoring answers that reading needs a login. */
export function onLoginRequired(fn: () => void) {
  needLogin = fn;
}

export function loginRequired() {
  needLogin();
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const token = getToken();
  // Not for the login: it has the token in its body, and behind a proxy with a password of
  // its own this header would take the password's place.
  if (token && method !== "GET" && path !== "/api/session")
    headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const resp = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  if (!resp.ok) {
    let detail = resp.statusText;
    let field: string | undefined;
    try {
      const data = await resp.json();
      if (typeof data.detail === "string") detail = data.detail;
      if (typeof data.field === "string") field = data.field;
    } catch {
      /* not JSON */
    }
    // monaitoring says more than "admin token required" only to the user's own proxy: show that.
    // A 401 with no `detail` comes from somewhere else, such as the proxy's own login.
    if (resp.status === 401) {
      if (detail === "login required") needLogin();
      const elsewhere = detail === resp.statusText;
      if (elsewhere && headers.Authorization)
        // The browser sends the saved token in place of the proxy's password.
        detail = "Refused before monaitoring. If your proxy asks for a password, remove the admin token under Settings.";
      else if (elsewhere || detail === "admin token required")
        detail = "Needs the admin token (Settings) or a trusted proxy login.";
    }
    throw new ApiError(resp.status, detail, field);
  }
  if (resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, body),
  put: <T>(path: string, body?: unknown) => request<T>("PUT", path, body),
  del: <T>(path: string) => request<T>("DELETE", path),
};
