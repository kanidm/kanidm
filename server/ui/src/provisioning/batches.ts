export const inBatches = <Item>(items: Item[], size: number): Item[][] =>
  Array.from({ length: Math.ceil(items.length / size) }, (_, index) =>
    items.slice(index * size, (index + 1) * size),
  );

/**
 * The batches for the items that are shown now. A batch stays as it is for as long as one of its
 * items is shown, and new items get batches of their own. Returns the same array if nothing changes.
 */
export function nextBatches(batches: string[][], shown: string[], size: number): string[][] {
  const wanted = new Set(shown);
  const kept = batches.filter((batch) => batch.some((item) => wanted.has(item)));
  const known = new Set(kept.flat());
  const added = [...wanted].filter((item) => !known.has(item));
  return added.length === 0 && kept.length === batches.length
    ? batches
    : [...kept, ...inBatches(added, size)];
}
