/** Padded standard base64, as the server uses it for files. */
export function encodeBase64(bytes: Uint8Array): string {
  // A call only has space for a limited number of arguments.
  const STEP = 0x8000;
  let text = "";
  for (let at = 0; at < bytes.length; at += STEP) {
    text += String.fromCharCode(...bytes.subarray(at, at + STEP));
  }
  return btoa(text);
}

/** Null if this is not what `encodeBase64` would return. */
export function decodeBase64(text: string): Uint8Array<ArrayBuffer> | null {
  try {
    const bytes = Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
    // `atob` ignores spaces and missing padding.
    return encodeBase64(bytes) === text ? bytes : null;
  } catch {
    return null;
  }
}
