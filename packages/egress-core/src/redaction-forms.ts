/**
 * Every encoded form of a secret value that the egress swap and response
 * scrubbing look for.
 *
 * Scanned forms: the raw value (>= 4 bytes) and, from 8 bytes up, standard
 * base64 padded and unpadded, base64url padded and unpadded, lowercase and
 * uppercase hex, encodeURIComponent, and form-URL-encoding
 * (application/x-www-form-urlencoded: '+' for spaces, every non-unreserved
 * byte %XX uppercased). Encoders disagree on padding, alphabet and case;
 * scanning only one variant would let the same bytes slip through in another
 * spelling.
 *
 * Length floors keep scrubbing from corrupting traffic: a near-empty "secret"
 * would match everywhere. Floors are measured in BYTES, not chars, so a
 * multibyte value cannot pass an 8-byte floor while its encoded forms stay
 * below a char-counted floor and leak unscrubbed.
 */

export const RAW_MIN_BYTES = 4;
export const FORM_MIN_BYTES = 8;

function base64Of(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function hexOf(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

/** RFC 8949-free form encoding: application/x-www-form-urlencoded. */
function formUrlEncode(value: string): string {
  // encodeURIComponent leaves - _ . ! ~ * ' ( ) and emits %20 for space; the
  // form alphabet keeps only A-Za-z0-9 - _ . * and encodes space as '+'.
  return encodeURIComponent(value)
    .replace(/[!'()~]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase())
    .replaceAll("%20", "+");
}

/** Every scanned form of one value, longest first (a value may prefix another form). */
export function redactionForms(value: string): string[] {
  const bytes = new TextEncoder().encode(value);
  if (bytes.byteLength < RAW_MIN_BYTES) return [];
  const forms = [value];
  if (bytes.byteLength >= FORM_MIN_BYTES) {
    const b64 = base64Of(bytes);
    const b64url = b64.replaceAll("+", "-").replaceAll("/", "_");
    const hex = hexOf(bytes);
    forms.push(
      b64,
      b64.replace(/=+$/, ""),
      b64url,
      b64url.replace(/=+$/, ""),
      hex,
      hex.toUpperCase(),
      encodeURIComponent(value),
      formUrlEncode(value),
    );
  }
  return forms.sort((a, b) => b.length - a.length);
}

