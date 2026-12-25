import { base64url, randomBytes } from "./encoding.js";

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Squared off throughout: every control is drawn here so no browser rounds it.
const STYLE = `
* { box-sizing: border-box; border-radius: 0; }
body { margin: 0; padding: 48px 16px; background: #f4f4f2; color: #111; font: 16px/1.5 system-ui, sans-serif; }
main { max-width: 440px; margin: 0 auto; padding: 32px; background: #fff; border: 1px solid #111; }
h1 { margin: 0 0 16px; font-size: 22px; line-height: 1.25; }
h2 { margin: 24px 0 8px; font-size: 13px; text-transform: uppercase; letter-spacing: 0.06em; }
p { margin: 0 0 12px; }
ul { margin: 0; padding: 0; list-style: none; }
li { padding: 8px 0; border-top: 1px solid #ddd; }
label { display: flex; gap: 10px; align-items: flex-start; }
input[type=checkbox] { appearance: none; flex: none; width: 18px; height: 18px; margin: 3px 0 0; border: 1px solid #111; background: #fff; }
input[type=checkbox]:checked { background: #111; box-shadow: inset 0 0 0 3px #fff; }
input[type=text], input[type=password] { appearance: none; display: block; width: 100%; padding: 12px; border: 1px solid #111; background: #fff; font: inherit; }
input[type=text] { font: 24px/1.2 ui-monospace, monospace; letter-spacing: 0.3em; }
input + .muted { margin-top: 8px; }
button { appearance: none; display: block; width: 100%; margin-top: 24px; padding: 14px; border: 1px solid #111; background: #111; color: #fff; font: inherit; font-weight: 600; cursor: pointer; }
:focus-visible { outline: 3px solid #2f6fed; outline-offset: 2px; }
.muted { color: #555; font-size: 14px; }
form + .muted { margin-top: 16px; }
.row { display: flex; gap: 12px; }
.row button { flex: 1; }
button.quiet { background: #fff; color: #111; }
li button { margin-top: 12px; }
a { color: #111; }
.error { padding: 10px 12px; border: 1px solid #b00020; color: #b00020; }
`;

/** A whole page. `body` is trusted HTML, so escape anything a caller supplied. `formLeaves` is
 *  for a form whose post ends in a redirect to another site, which `form-action` would block. */
export function page(status: number, title: string, body: string, formLeaves = false): Response {
  const nonce = base64url(randomBytes(16));
  const formAction = formLeaves ? "" : " form-action 'self';";
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>${escapeHtml(title)}</title>
<style nonce="${nonce}">${STYLE}</style>
</head>
<body>
<main>
<h1>${escapeHtml(title)}</h1>
${body}
</main>
</body>
</html>`;
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      // The link holds a secret, so it is kept from other sites. Not "no-referrer":
      // that makes a browser send "Origin: null" with the form, which is refused.
      "referrer-policy": "same-origin",
      "x-frame-options": "DENY",
      "x-content-type-options": "nosniff",
      "content-security-policy": `default-src 'none'; style-src 'nonce-${nonce}';${formAction} frame-ancestors 'none'; base-uri 'none'`,
    },
  });
}

/** A page with a message and nothing to do. */
export function notice(status: number, title: string, message: string): Response {
  return page(status, title, `<p>${escapeHtml(message)}</p>`);
}

export function redirect(location: string): Response {
  return new Response(null, { status: 303, headers: { location, "cache-control": "no-store" } });
}

/** For a form posted after the session ended. A link, because a page's form may not redirect off-site. */
export function signedOut(signInUrl: string): Response {
  return page(
    401,
    "Sign in to continue",
    `<p>Your session has ended.</p><p><a href="${escapeHtml(signInUrl)}">Sign in and try again</a></p>`,
  );
}

/** The field a person pastes their API key into. `hint` is the tail of a key already connected.
 *  `optional` is a key the owner keeps: an approval goes through without one. */
export function keyField(apiName: string, hint: string | null, kind: "stored" | "carried" | "optional"): string {
  const about = {
    stored: "Calls are made with this key. It is stored encrypted and never shown to the agent.",
    carried: "Calls are made with this key. It is locked before the agent carries it, not stored, and never shown to the agent.",
    optional: hint
      ? "Calls are made with this key. It is never shown to the agent."
      : "Calls are made with this key. It is never shown to the agent. You can leave this blank, but calls that need a key will not work until you add one.",
  }[kind];
  const connected = hint
    ? `<p class="muted">A key ending in <strong>${escapeHtml(hint)}</strong> is connected. Leave this blank to keep using it.</p>`
    : "";
  return `<h2><label for="api_key">Your ${escapeHtml(apiName)} API key</label></h2>
${connected}
<input type="password" id="api_key" name="api_key" autocomplete="off"${hint || kind === "optional" ? "" : " required"}>
<p class="muted">${about}</p>`;
}
