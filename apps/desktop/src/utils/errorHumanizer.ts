/**
 * User-facing error humanizer (docs/6.3 U09 & U12).
 *
 * Maps backend/protocol error codes into structured Chinese/English guidance:
 *   - title / summary (what happened)
 *   - unchangedNote (what data/state stayed safe)
 *   - nextSteps (actionable recovery)
 *   - technicalDetail (raw error code + detail for diagnostics / copy only)
 */

import { translate, type MessageKey } from "../i18n";

export interface HumanizedError {
  summary: string;
  unchangedNote: string;
  nextStep: string;
  technicalDetail: string;
  code: string;
  retryable: boolean;
}

type Lang = "zh" | "en";

interface ErrorCatalogEntry {
  summaryKey: MessageKey;
  unchangedKey: MessageKey;
  nextKey: MessageKey;
  retryable: boolean;
}

const ERROR_CATALOG: Record<string, ErrorCatalogEntry> = {
  ENV_UNAVAILABLE: {
    summaryKey: "errHumanEnvUnavailableSummary",
    unchangedKey: "errHumanEnvUnavailableUnchanged",
    nextKey: "errHumanEnvUnavailableNext",
    retryable: true,
  },
  INVALID_PARAMS: {
    summaryKey: "errHumanInvalidParamsSummary",
    unchangedKey: "errHumanInvalidParamsUnchanged",
    nextKey: "errHumanInvalidParamsNext",
    retryable: false,
  },
  VAULT_LOCKED: {
    summaryKey: "errHumanVaultLockedSummary",
    unchangedKey: "errHumanVaultLockedUnchanged",
    nextKey: "errHumanVaultLockedNext",
    retryable: true,
  },
  KEYRING_UNAVAILABLE: {
    summaryKey: "errHumanKeyringUnavailableSummary",
    unchangedKey: "errHumanKeyringUnavailableUnchanged",
    nextKey: "errHumanKeyringUnavailableNext",
    retryable: true,
  },
  ORG_AUTH_DENIED: {
    summaryKey: "errHumanOrgAuthDeniedSummary",
    unchangedKey: "errHumanOrgAuthDeniedUnchanged",
    nextKey: "errHumanOrgAuthDeniedNext",
    retryable: false,
  },
  AUTH_SCOPE_VIOLATION: {
    summaryKey: "errHumanAuthScopeViolationSummary",
    unchangedKey: "errHumanAuthScopeViolationUnchanged",
    nextKey: "errHumanAuthScopeViolationNext",
    retryable: false,
  },
  VERSION_CONFLICT: {
    summaryKey: "errHumanVersionConflictSummary",
    unchangedKey: "errHumanVersionConflictUnchanged",
    nextKey: "errHumanVersionConflictNext",
    retryable: false,
  },
  REMOTE_AUTH_FAILED: {
    summaryKey: "errHumanRemoteAuthFailedSummary",
    unchangedKey: "errHumanRemoteAuthFailedUnchanged",
    nextKey: "errHumanRemoteAuthFailedNext",
    retryable: false,
  },
  REMOTE_HOST_KEY_MISMATCH: {
    summaryKey: "errHumanRemoteHostKeyMismatchSummary",
    unchangedKey: "errHumanRemoteHostKeyMismatchUnchanged",
    nextKey: "errHumanRemoteHostKeyMismatchNext",
    retryable: false,
  },
  REMOTE_DOCKER_MISSING: {
    summaryKey: "errHumanRemoteDockerMissingSummary",
    unchangedKey: "errHumanRemoteDockerMissingUnchanged",
    nextKey: "errHumanRemoteDockerMissingNext",
    retryable: false,
  },
  TOPOLOGY_CYCLE_DETECTED: {
    summaryKey: "errHumanTopologyCycleSummary",
    unchangedKey: "errHumanTopologyCycleUnchanged",
    nextKey: "errHumanTopologyCycleNext",
    retryable: false,
  },
};

function normalizeCode(raw?: string | null): string {
  const s = (raw ?? "").trim().toUpperCase().replace(/[^A-Z0-9_]/g, "_");
  return s || "OPERATION_FAILED";
}

export function humanizeError(
  error: { code?: string | null; message?: string | null; hint?: string | null } | string | null | undefined,
  lang: Lang = "zh",
): HumanizedError {
  let rawCode = "";
  let rawMsg = "";
  let rawHint = "";

  if (typeof error === "string") {
    const trimmed = error.trim();
    const m = /^([A-Z][A-Z0-9_]{2,}):\s*(.*)$/s.exec(trimmed);
    if (m) {
      rawCode = m[1];
      rawMsg = m[2].trim();
    } else {
      rawMsg = trimmed;
    }
  } else if (error && typeof error === "object") {
    rawCode = String(error.code ?? "").trim();
    rawMsg = String(error.message ?? "").trim();
    rawHint = String(error.hint ?? "").trim();
  }

  const code = normalizeCode(rawCode);
  const entry = ERROR_CATALOG[code];
  const detailParts = [code];
  if (rawMsg) detailParts.push(rawMsg);
  if (rawHint) detailParts.push(`hint: ${rawHint}`);
  const technicalDetail = detailParts.join(" · ");

  if (entry) {
    return {
      summary: translate(lang, entry.summaryKey),
      unchangedNote: translate(lang, entry.unchangedKey),
      nextStep: rawHint || translate(lang, entry.nextKey),
      technicalDetail,
      code,
      retryable: entry.retryable,
    };
  }

  return {
    summary: rawMsg || translate(lang, "errHumanFallbackSummary"),
    unchangedNote: translate(lang, "errHumanFallbackUnchanged"),
    nextStep: rawHint || translate(lang, "errHumanFallbackNext"),
    technicalDetail,
    code,
    retryable: true,
  };
}

/** Compact single-line user-friendly Chinese/English error text (no raw ALL_CAPS code prefix). */
export function formatHumanErrorText(
  error: { code?: string | null; message?: string | null; hint?: string | null } | string | null | undefined,
  lang: Lang = "zh",
): string {
  const h = humanizeError(error, lang);
  return translate(lang, "errHumanSummaryJoin", {
    summary: h.summary,
    nextStep: h.nextStep,
  });
}
