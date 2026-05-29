/** Shared tiny UI helpers. */

export function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Trigger a browser download of a text file. */
export function downloadText(filename: string, text: string): void {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

/** Render a GitHub permissions map as a compact string. */
export function permsLabel(perms?: Record<string, string>): string {
  if (!perms || Object.keys(perms).length === 0) return "contents: read (default)";
  return Object.entries(perms).map(([k, v]) => `${k}: ${v}`).join(", ");
}
