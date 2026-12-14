// API wrapper for Team 3 FastAPI backend (proxied at /api/... through frontend/server.py).

export class ApiError extends Error {
  constructor(status, message, data) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

function describe(status, data) {
  if (status === 502) {
    return (data && data.detail) || 'The Team 3 API is not reachable on 127.0.0.1:8300.';
  }
  if (data && typeof data.detail === 'string') return data.detail;
  if (data && Array.isArray(data.detail)) {
    return data.detail.map((d) => d.msg || JSON.stringify(d)).join('; ');
  }
  if (data && data.detail && typeof data.detail === 'object') {
    return data.detail.message || data.detail.error || JSON.stringify(data.detail);
  }
  if (data && data.error) return data.error;
  return `Request failed (${status}).`;
}

export async function request(method, path, { body, query, raw = false } = {}) {
  let url = path;
  if (query) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null && v !== '') q.set(k, String(v));
    }
    const s = q.toString();
    if (s) url += `?${s}`;
  }
  const init = {
    method,
    headers: {
      Accept: 'application/json',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
  };
  if (body !== undefined) init.body = JSON.stringify(body);
  let res;
  try {
    res = await fetch(url, init);
  } catch {
    throw new ApiError(0, 'The local server did not answer. Is frontend/server.py running?');
  }
  if (raw) {
    if (!res.ok) throw new ApiError(res.status, describe(res.status, null));
    return res.text();
  }
  let data = null;
  const text = await res.text();
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { detail: text.slice(0, 300) };
    }
  }
  if (!res.ok) throw new ApiError(res.status, describe(res.status, data), data);
  return data;
}

export const get = (path, opts) => request('GET', path, opts);
export const post = (path, body, opts = {}) => request('POST', path, { ...opts, body: body ?? {} });
export const API = '/api';
