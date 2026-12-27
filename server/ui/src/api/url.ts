/**
 * The parsed address, or null if it is not valid. `URL.parse` does the same, but Safari only has it
 * from version 18, and every login needs this.
 */
export function parseUrl(address: string, base?: string): URL | null {
  try {
    return new URL(address, base);
  } catch {
    return null;
  }
}
