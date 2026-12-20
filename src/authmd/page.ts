import { base64url, randomBytes } from "../encoding.js";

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
input[type=text] { appearance: none; display: block; width: 100%; padding: 12px; border: 1px solid #111; background: #fff; font: 24px/1.2 ui-monospace, monospace; letter-spacing: 0.3em; }
button { appearance: none; display: block; width: 100%; margin-top: 24px; padding: 14px; border: 1px solid #111; background: #111; color: #fff; font: inherit; font-weight: 600; cursor: pointer; }
:focus-visible { outline: 3px solid #2f6fed; outline-offset: 2px; }
.muted { color: #555; font-size: 14px; }
form + .muted { margin-top: 16px; }
.error { padding: 10px 12px; border: 1px solid #b00020; color: #b00020; }
`;

/** A whole page. `body` is trusted HTML, so escape anything a caller supplied. */
export function page(status: number, title: string, body: string): Response {
  const nonce = base64url(randomBytes(16));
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
      "content-security-policy": `default-src 'none'; style-src 'nonce-${nonce}'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
    },
  });
}

/** A page with a message and nothing to do. */
export function notice(status: number, title: string, message: string): Response {
  return page(status, title, `<p>${escapeHtml(message)}</p>`);
}
