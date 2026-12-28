import { describe, expect, it } from "vitest";
import { nextBatches } from "./batches";

describe("batches of a list that changes", () => {
  it("only add what is new, and keep the others as they are", () => {
    const first = nextBatches([], ["a", "b", "c", "a"], 2);
    expect(first).toEqual([["a", "b"], ["c"]]);
    expect(nextBatches(first, ["c", "b", "a"], 2)).toBe(first);
    // Somebody left a batch, which still has another one.
    expect(nextBatches(first, ["b", "c"], 2)).toBe(first);
    const grown = nextBatches(first, ["b", "c", "d", "e", "f"], 2);
    expect(grown).toEqual([["a", "b"], ["c"], ["d", "e"], ["f"]]);
    expect(grown[0]).toBe(first[0]);
  });

  it("end when nothing of them is shown", () => {
    const first = nextBatches([], ["a", "b", "c"], 2);
    expect(nextBatches(first, ["c"], 2)).toEqual([["c"]]);
    expect(nextBatches(first, [], 2)).toEqual([]);
  });
});
