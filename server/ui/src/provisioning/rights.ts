import type { Status } from "@/api/scimOutbound";
import { useActions, type Actions, type DestinationState } from "./useActions";

/** What the user can do with a destination, once editing is unlocked. */
const RIGHTS = {
  rename: ({ access }: Status) => access.configure,
  setDomains: ({ access }: Status) => access.allowed_domains,
  setAddress: ({ access }: Status) => access.endpoint,
  setToken: ({ access }: Status) => access.credential,
  removeToken: ({ access }: Status) => access.credential,
  use: ({ access, local_replica: replica }: Status) => access.designate && replica !== undefined,
  start: ({ access }: Status) => access.designate,
  stop: ({ access }: Status) => access.designate,
  move: ({ access }: Status) => access.designate,
  turnOn: ({ access }: Status) => access.configure && access.enable,
  recover: ({ access }: Status) => access.configure && access.enable,
  pause: ({ access }: Status) => access.configure,
  resume: ({ access }: Status) => access.configure,
  addRule: ({ access, policy }: Status) =>
    access.rules && access.routing && access.display && policy !== null,
} as const satisfies Record<string, (status: Status) => boolean>;

export type DestinationAction = keyof typeof RIGHTS;
export type DestinationActions = Actions<DestinationAction>;

export const isAllowed = (status: Status, action: DestinationAction): boolean =>
  RIGHTS[action](status);

export const useDestinationActions = (state: DestinationState): DestinationActions =>
  useActions(state, (action) => isAllowed(state.status, action));
