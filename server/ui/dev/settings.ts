import { join } from "node:path";

/** The address that the development kanidmd listens on. */
export const SERVER_PORT = 8453;
export const SERVER_ORIGIN = `https://localhost:${SERVER_PORT}`;
/** One of the roles that have a UI. */
export const SERVER_ROLE = process.env["SERVER_ROLE"] ?? "WriteReplica";

/**
 * The address of the client. The development kanidmd is configured to use this as its origin. Vite
 * serves the client there while you work on it. With `UI_SERVED=1`, which the browser tests use, it
 * is the address of kanidmd itself.
 */
export const CLIENT_PORT = 5173;
export const CLIENT_ORIGIN =
  process.env["UI_SERVED"] === "1" ? SERVER_ORIGIN : `https://localhost:${CLIENT_PORT}`;

/** The development kanidmd holds this from before it starts, so that only one uses `STATE_DIR`. */
export const LOCK_PORT = 8454;

/** Used by browser tests that mock the API. */
export const MOCK_PORT = 5174;

/** Everything that belongs to the development kanidmd. It is deleted when the server stops. */
export const STATE_DIR = join(import.meta.dirname, "..", ".kanidmd");
export const CA_FILE = join(STATE_DIR, "ca.pem");
export const CERT_FILE = join(STATE_DIR, "chain.pem");
export const KEY_FILE = join(STATE_DIR, "key.pem");
/** The names and passwords of the synthetic accounts. */
export const LOGINS_FILE = join(STATE_DIR, "logins.json");

export interface Login {
  username: string;
  password: string;
}

export interface Logins {
  /** The built-in administrator of people and groups, whose sessions can always make changes. */
  administrator: Login;
  /** The built-in administrator of the domain, who configures external providers. */
  domainAdministrator: Login;
  /** Someone who has to unlock editing to make changes. */
  person: Login;
  /** The same, with a POSIX account, so they can have SSH keys and a UNIX password. */
  posixPerson: Login;
}

/**
 * The policy for responses under `/ui`, from "Content security policy" in the web client and HTTP
 * API design.
 */
export const CONTENT_SECURITY_POLICY = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");
