import {
  decide,
  describeScopes,
  hasTransactionEnded,
  isConsentRefused,
  nextStep,
  type Account,
  type AppLocation,
  type SeenItem,
} from "@/api/authorise";
import { InvalidResponseError } from "@/api/request";
import type { Session } from "@/api/session";

export type LoginStep =
  | {
      name: "login";
      hint: string;
      /** The user asked for this, and the server did not. There can still be a session. */
      isSwitch: boolean;
      account: Account | null;
    }
  | { name: "verify"; account: Account };

/** What to show. An account is the one that the server decided the step for. */
export type Step =
  | { name: "loading" }
  | LoginStep
  | {
      name: "consent";
      account: Account;
      seen: SeenItem[];
      /** The names of scopes that this client does not know. */
      other: string[];
      email: string | null;
      /** The resource that the access token is for, or null if the application didn't name one. */
      resource: string | null;
    }
  | {
      name: "dynamic_consent";
      account: Account;
      serviceName: string;
      unverifiedLabel: string | null;
      registration: string;
      scopes: string[];
      piiScopes: string[];
      backgroundAccess: boolean;
      resource: string | null;
    }
  | { name: "redirect"; location: AppLocation }
  | { name: "denied"; account: Account; operationId: string | null }
  /** The transaction has expired or is complete, or another one has replaced it. */
  | { name: "ended" }
  /** The server could not be asked for the step. */
  | { name: "failed"; error: unknown };

export type Note =
  /** The user has to decide again, about what could be something else. */
  | { kind: "changed" }
  /** The server accepted a login, but still needs one. */
  | { kind: "again" }
  | { kind: "error"; error: unknown };

export interface AuthoriseState {
  step: Step;
  /** This is different for every step, even if the server returns the same one again. */
  id: number;
  /** The name of the application, once the server has sent it. */
  app: string | null;
  /** The request that is in progress. Until it ends, the user can't decide. */
  waitingFor: "next" | "permit" | "reject" | null;
  note: Note | null;
}

export interface AuthoriseOptions {
  /** The ID of the transaction. */
  tx: string;
  /** Get the session from the server again. */
  getSession: () => Promise<Session>;
  /** Go to the application. */
  open: (address: string) => void;
}

interface NextStep {
  step: Step;
  app: string | null;
  consentToken: string | null;
}

const INITIAL: AuthoriseState = {
  step: { name: "loading" },
  id: 0,
  app: null,
  waitingFor: null,
  note: null,
};

/**
 * Signing in to an application. The server decides every step, and is asked again whenever the user
 * signs in or the account changes. What the user decided is never sent again without them.
 *
 * The consent token is only kept here, and not longer than the step that it belongs to.
 */
export class AuthoriseFlow {
  readonly #options: AuthoriseOptions;
  readonly #listeners = new Set<() => void>();
  #state: AuthoriseState = INITIAL;
  #run: AbortController | null = null;
  #consentToken: string | null = null;
  /** The user has not seen yet that they have to decide again. */
  #hasChanged = false;

  constructor(options: AuthoriseOptions) {
    this.#options = options;
  }

  readonly getState = (): AuthoriseState => this.#state;

  readonly subscribe = (listener: () => void): (() => void) => {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  };

  /** Ask the server for the step, in place of any request that is in progress. */
  async refresh(): Promise<void> {
    const run = this.#begin("next");
    try {
      const next = await this.#ask(run.signal);
      this.#show(run, next, null);
    } catch (error) {
      this.#fail(run, error);
    }
  }

  /** Forget everything, and ignore the answer of a request that is in progress. */
  stop(): void {
    this.#run?.abort();
    this.#run = null;
    this.#consentToken = null;
    this.#hasChanged = false;
    this.#set({ ...INITIAL, id: this.#state.id + 1 });
  }

  /** Ask for the step again if it was for another account than the current one. */
  checkAccount(uuid: string | null): void {
    const { step } = this.#state;
    if (this.#run || !("account" in step) || uuid === (step.account?.uuid ?? null)) {
      return;
    }
    if (step.name === "login" && (step.isSwitch || uuid === null)) {
      // The user is already signing in. If they chose to, they must not continue as anybody else.
      return;
    }
    this.#hasChanged ||= this.#consentToken !== null;
    void this.refresh();
  }

  /** Let the user sign in to another account. The current session remains until they have. */
  switchAccount(): void {
    const { step } = this.#state;
    if (this.#run || !("account" in step)) {
      return;
    }
    this.#consentToken = null;
    this.#set({
      step: { name: "login", hint: "", isSwitch: true, account: step.account },
      id: this.#state.id + 1,
      note: null,
    });
  }

  /**
   * Continue after a login or verification that began in `step`. Returns whether it had an effect.
   * If the answer to the credentials was lost, `isAccepted` is false, and only a change of the
   * session or of the step shows that the server accepted them.
   */
  async completeLogin(step: LoginStep, isAccepted: boolean): Promise<boolean> {
    if (this.#state.step !== step) {
      // Another step has taken its place. The session can have changed all the same.
      await this.#options.getSession();
      return false;
    }
    const run = this.#begin("next");
    try {
      const session = await this.#options.getSession();
      if (run.signal.aborted || session.state !== "authenticated") {
        return false;
      }
      if (!isAccepted && step.name === "login" && step.isSwitch) {
        // Another account could have signed in elsewhere. The user did not choose that one, and
        // could continue to the application without seeing it.
        return false;
      }
      const isCertain = isAccepted || session.uuid !== step.account?.uuid;
      const next = await this.#ask(run.signal).catch((error: unknown) => {
        if (!isCertain && !hasTransactionEnded(error)) {
          throw error;
        }
        // Do not ask for the credentials again because of this.
        this.#fail(run, error);
        return null;
      });
      if (!next) {
        return true;
      }
      if (!isCertain && next.step.name === step.name) {
        return false;
      }
      const isAgain = next.step.name === "login" || next.step.name === "verify";
      this.#show(run, next, isAgain ? { kind: "again" } : null);
      return true;
    } finally {
      if (this.#run === run) {
        this.#run = null;
        this.#set({ waitingFor: null });
      }
    }
  }

  /** Send what the user decided. If its outcome is unknown, the user can decide again. */
  async decide(decision: "permit" | "reject", step = this.#state.step): Promise<void> {
    const consentToken = this.#consentToken;
    if (this.#run || !consentToken || step !== this.#state.step) {
      return;
    }
    const run = this.#begin(decision);
    try {
      const location = await decide(this.#options.tx, decision, consentToken);
      const { app } = this.#state;
      this.#show(run, { step: { name: "redirect", location }, app, consentToken: null }, null);
    } catch (error) {
      if (run.signal.aborted) {
        return;
      }
      if (hasTransactionEnded(error)) {
        this.#fail(run, error);
      } else if (isConsentRefused(error)) {
        this.#hasChanged = true;
        await this.refresh();
      } else {
        this.#run = null;
        this.#set({ waitingFor: null, note: { kind: "error", error } });
      }
    }
  }

  #set(change: Partial<AuthoriseState>): void {
    this.#state = { ...this.#state, ...change };
    this.#listeners.forEach((listener) => listener());
  }

  #begin(waitingFor: NonNullable<AuthoriseState["waitingFor"]>): AbortController {
    this.#run?.abort();
    const run = new AbortController();
    this.#run = run;
    this.#set({ waitingFor, note: null });
    return run;
  }

  async #ask(signal: AbortSignal, isRepeated = false): Promise<NextStep> {
    const { data, operationId } = await nextStep(this.#options.tx, signal);
    if (data.step === "redirect") {
      const { app } = this.#state;
      return { step: { name: "redirect", location: data.location }, app, consentToken: null };
    }

    const session = await this.#options.getSession();
    signal.throwIfAborted();
    const current =
      session.state === "authenticated" ? { uuid: session.uuid, spn: session.spn } : null;
    // Neither the service nor the unverified label identifies the application we will open.
    const next = {
      app: data.step === "dynamic_consent" ? null : data.client_name,
      consentToken: null,
    };
    if (data.step === "login") {
      const hint = data.login_hint ?? "";
      return { ...next, step: { name: "login", hint, isSwitch: false, account: current } };
    }
    const { account } = data;
    if (account.uuid !== current?.uuid) {
      // The session has changed since, so this is the step of somebody else.
      if (isRepeated) {
        throw new InvalidResponseError(operationId, "The step and session have other accounts");
      }
      return this.#ask(signal, true);
    }
    switch (data.step) {
      case "verify":
        return { ...next, step: { name: "verify", account } };
      case "denied":
        return { ...next, step: { name: "denied", account, operationId } };
      case "dynamic_consent":
        return {
          ...next,
          consentToken: data.consent_token,
          step: {
            name: "dynamic_consent",
            account,
            serviceName: data.service_name,
            unverifiedLabel: data.unverified_label ?? null,
            registration: data.registration,
            scopes: data.scopes,
            piiScopes: data.pii_scopes,
            backgroundAccess: data.background_access,
            resource: data.resource ?? null,
          },
        };
      case "consent": {
        const { email, scopes, consent_token } = data;
        const resource = data.resource ?? null;
        const seen = describeScopes(scopes);
        const step = { name: "consent" as const, account, email, resource, ...seen };
        return { ...next, step, consentToken: consent_token };
      }
    }
  }

  #show(run: AbortController, { step, app, consentToken }: NextStep, note: Note | null): void {
    if (this.#run !== run) {
      return;
    }
    this.#run = null;
    this.#consentToken = consentToken;
    const isChanged = this.#hasChanged && consentToken !== null;
    this.#hasChanged = false;
    this.#set({
      step,
      id: this.#state.id + 1,
      app,
      waitingFor: null,
      note: isChanged ? { kind: "changed" } : note,
    });
    if (step.name === "redirect") {
      this.#options.open(step.location.address);
    }
  }

  #fail(run: AbortController, error: unknown): void {
    if (this.#run !== run) {
      return;
    }
    this.#run = null;
    this.#consentToken = null;
    const step: Step = hasTransactionEnded(error) ? { name: "ended" } : { name: "failed", error };
    this.#set({ step, id: this.#state.id + 1, waitingFor: null, note: null });
  }
}
