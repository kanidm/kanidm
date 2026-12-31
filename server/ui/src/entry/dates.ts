/** The attributes with a date and time, which is stored in UTC and shown in the user's time zone. */
export const isDate = (attribute: string): boolean =>
  attribute === "account_valid_from" || attribute === "account_expire";

/** The value for an input of the type `datetime-local`, which has no time zone. */
export function toLocalInput(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  const pad = (part: number, length = 2) => String(part).padStart(length, "0");
  const day = [pad(date.getFullYear(), 4), pad(date.getMonth() + 1), pad(date.getDate())].join("-");
  return `${day}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/**
 * The latest date for such an input, so that the year has four digits. The day before the last one
 * is in that year in every time zone.
 */
export const LAST_LOCAL_INPUT = "9999-12-30T23:59";

/**
 * The opposite. A date without a time zone is in the user's. The server refuses what isn't a date,
 * so this leaves it as it is. Without a value, the server would remove the date.
 */
export function fromLocalInput(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toISOString();
}

const HOUR = 3600;
const DAY = 24 * HOUR;

/** The attributes with a duration, which is stored in seconds, and the unit in which it is shown. */
const UNITS = {
  oauth2_refresh_token_expiry: HOUR,
  oauth2_grant_lifetime: DAY,
  oauth2_refresh_token_reuse: HOUR,
};
export type Duration = keyof typeof UNITS;

export const isDuration = (attribute: string): attribute is Duration =>
  Object.hasOwn(UNITS, attribute);
export const fromSeconds = (attribute: Duration, seconds: string): string =>
  String(Number(seconds) / UNITS[attribute]);
export const toSeconds = (attribute: Duration, value: string): string =>
  String(Math.round(Number(value) * UNITS[attribute]));

/**
 * As the user would enter it, because 1.000 is one in the field and a thousand in some languages.
 * It has enough digits for a second in days, the shortest time that the server can have.
 */
export const plain = (value: number) => String(Number(value.toFixed(6)));

/** How many midnights have passed since then, in the user's time zone. */
export function daysAgo(date: Date, now = new Date()): number {
  const midnight = (time: Date) => Date.UTC(time.getFullYear(), time.getMonth(), time.getDate());
  return Math.round((midnight(now) - midnight(date)) / (DAY * 1000));
}

export function formatDateTime(value: string | Date): string {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "long", timeStyle: "short" }).format(
    new Date(value),
  );
}

export function formatDay(value: string): string {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium" }).format(new Date(value));
}

export function formatLongDay(value: Date): string {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "long" }).format(value);
}
