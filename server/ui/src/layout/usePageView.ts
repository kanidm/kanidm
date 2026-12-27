import { useLocation, useNavigate } from "@tanstack/react-router";
import { useCallback } from "react";
import { useSession } from "@/session/SessionGate";

/** What the user chose to see in a page. */
export interface PageView {
  search?: string;
  /** Counted from 0. */
  page?: number;
  hasBuiltIn?: boolean;
  tab?: string;
  hasEnded?: boolean;
}

/** Another account can continue in the same tab. What the user searched for is not for them. */
export type StoredPageView = PageView & { account: string };

/**
 * Keeps this in the history of the browser, so that it returns when the user goes back. It is not in
 * the address, which others can see and choose.
 */
export function usePageView(): [PageView, (change: PageView) => void] {
  const navigate = useNavigate();
  const { uuid } = useSession();
  const stored = useLocation({ select: ({ state }) => state.view });
  const view = stored?.account === uuid ? stored : {};
  const change = useCallback(
    (next: PageView) => {
      void navigate({
        to: ".",
        replace: true,
        resetScroll: false,
        state: ({ view: previous, ...state }) => ({
          ...state,
          view: { ...(previous?.account === uuid && previous), ...next, account: uuid },
        }),
      });
    },
    [navigate, uuid],
  );
  return [view, change];
}
