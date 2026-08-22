import { Scopes } from "@aps_sdk/authentication";

/** The only scope these examples need; every tool here is read-only. */
export const DEFAULT_SCOPES: Scopes[] = [Scopes.DataRead];

/** Renew a bit before actual expiry, so we never hand out a token that expires mid-request. */
export const EXPIRY_SAFETY_MARGIN_MS = 60_000;
