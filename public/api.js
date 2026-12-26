let onSignedOut = null;
// Called when a request shows that the session ended elsewhere (expired, or the password was changed).
export const whenSignedOut = (fn) => { onSignedOut = fn; };

export async function api(method, url, body) {
  const isBlob = body instanceof Blob;
  let res;
  try {
    res = await fetch(url, {
      method,
      headers: { 'X-Photo-Share': '1', ...(body && !isBlob && { 'Content-Type': 'application/json' }) },
      body: body && !isBlob ? JSON.stringify(body) : body,
    });
  } catch {
    throw new Error('Could not reach the server. Check your connection and try again');
  }
  if (!res.ok) {
    const err = new Error((await res.json().catch(() => ({}))).error ?? `Request failed (${res.status})`);
    err.status = res.status;
    if (res.status === 401) await onSignedOut?.();
    throw err;
  }
  return res.headers.get('Content-Type') === 'application/json' ? res.json() : res.arrayBuffer();
}
