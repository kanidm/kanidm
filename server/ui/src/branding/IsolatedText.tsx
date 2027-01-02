import { partsOf } from "./names";

/** Text with names from `isolate`. Their direction does not affect the text around them. */
export function IsolatedText({ children }: { children: string }) {
  return partsOf(children).map(({ text, isName }, index) =>
    isName ? <bdi key={index}>{text}</bdi> : text,
  );
}
