import {
  createContext,
  use,
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";

const DURATION_MS = 3500;

const SayContext = createContext<(text: string) => void>(() => undefined);

/** Shows the messages of `useSay`, also while the user goes to another page. */
export function ToastProvider({ children }: { children: ReactNode }) {
  const [text, say] = useToast();
  return (
    <SayContext value={say}>
      {children}
      <Toast text={text} />
    </SayContext>
  );
}

/** Show a message that disappears by itself. */
export function useSay(): (text: string) => void {
  return use(SayContext);
}

/**
 * The same for a dialog, which has to contain its messages. While it is open, screen readers ignore
 * everything else.
 */
export function useToast(): [string, (text: string) => void] {
  const [text, setText] = useState("");
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  const show = useCallback((value: string) => {
    clearTimeout(timer.current);
    setText(value);
    timer.current = setTimeout(() => setText(""), DURATION_MS);
  }, []);
  return [text, show];
}

/** Screen readers only announce changes, so this is always there. */
export function Toast({ text }: { text: string }) {
  return (
    <output
      // Above what a page keeps at the bottom of the screen.
      className="pointer-events-none fixed inset-x-0 bottom-6 z-50 flex justify-center px-4 in-[html:has([data-bottom-bar])]:bottom-40"
    >
      {text && (
        <span className="rounded-lg border border-toast-border bg-toast px-4.5 py-3 text-toast-foreground shadow-floating">
          {text}
        </span>
      )}
    </output>
  );
}
