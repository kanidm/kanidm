interface Range {
  top: number;
  bottom: number;
}

/** Space between what is shown and the edge of the screen, as an outline needs some. */
const MARGIN = 12;

/**
 * How far to scroll so that the visible part of the page has `all`, or at least `needed` if there is
 * not enough space.
 */
export function scrollDistance(visible: Range, all: Range, needed: Range): number {
  const space = visible.bottom - visible.top - 2 * MARGIN;
  const { top, bottom } = all.bottom - all.top <= space ? all : needed;
  const above = top - MARGIN - visible.top;
  const below = bottom + MARGIN - visible.bottom;
  if (above < 0) {
    return above;
  }
  // If not even this has enough space, its beginning counts.
  return below > 0 ? Math.min(below, above) : 0;
}

/**
 * Scroll to a field and the errors that describe it, if they are not in the part of the page that
 * the user can see. An on-screen keyboard covers the rest.
 */
export function keepInView(
  input: HTMLInputElement,
  /** Something at the bottom of the screen that is in front of the page. */
  cover?: HTMLElement | null,
): void {
  const parts: HTMLElement[] = [input, ...(input.labels ?? [])];
  for (const id of input.getAttribute("aria-describedby")?.split(" ") ?? []) {
    const description = document.getElementById(id);
    if (description) {
      parts.push(description);
    }
  }
  const ranges = parts.map((part) => part.getBoundingClientRect());
  const { visualViewport } = window;
  const top = visualViewport?.offsetTop ?? 0;
  const bottom = top + (visualViewport?.height ?? window.innerHeight);
  const distance = scrollDistance(
    { top, bottom: Math.min(bottom, cover?.getBoundingClientRect().top ?? bottom) },
    {
      top: Math.min(...ranges.map((range) => range.top)),
      bottom: Math.max(...ranges.map((range) => range.bottom)),
    },
    input.getBoundingClientRect(),
  );
  if (distance !== 0) {
    window.scrollBy({ top: distance, behavior: "instant" });
  }
}
