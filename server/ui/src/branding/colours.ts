/** The three colours of a theme, each as `#` and six hexadecimal digits. */
export interface Palette {
  /** Behind everything else. */
  panel: string;
  /** Text and icons on the panel. */
  lettering: string;
  /** The current page in the menu. The text in it has the colour of the panel. */
  accent: string;
}

/** The least contrast of text, from WCAG AA. */
export const MINIMUM_CONTRAST = 4.5;

const COLOUR = /^#[0-9A-Fa-f]{6}$/;

export const isColour = (text: string): boolean => COLOUR.test(text);

/** The relative luminance that WCAG defines. */
function luminance(colour: string): number {
  const [red = 0, green = 0, blue = 0] = [1, 3, 5].map((at) => {
    const channel = Number.parseInt(colour.slice(at, at + 2), 16) / 255;
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
}

/** Whether other colours have to be lighter than this one, as they can't get dark enough. */
export const isDark = (colour: string): boolean => luminance(colour) < 0.18;

/** The contrast between two colours, from 1 to 21. */
export function contrast(one: string, other: string): number {
  const [dark = 0, light = 0] = [luminance(one), luminance(other)].toSorted((a, b) => a - b);
  return (light + 0.05) / (dark + 0.05);
}

/** Whether all text in these colours can be read. The server accepts nothing else. */
export function isReadable({ panel, lettering, accent }: Palette): boolean {
  return (
    [panel, lettering, accent].every(isColour) &&
    [lettering, accent].every((colour) => contrast(colour, panel) >= MINIMUM_CONTRAST)
  );
}
