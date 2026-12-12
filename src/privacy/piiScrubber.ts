import { createHmac } from "node:crypto";
import { TamperEvidentAuditLog } from "../audit/auditLog";

export interface RawResidentIntakeRecord {
  residentLegalName: string;
  dateOfBirthIso: string;
  ssnLastFour?: string;
  streetAddress?: string;
  city: string;
  county: string;
  stateCode: string;
  zipCode: string;
  phoneNumber?: string;
  emailAddress?: string;
  householdSize: number;
  narrativeNotes?: string;
}

export interface ScrubbedResidentEnvelope {
  residentPseudonymRef: string;
  jurisdictionCounty: string;
  jurisdictionState: string;
  zipPrefixThree: string;
  ageBracket: "MINOR_UNDER_18" | "ADULT_18_64" | "OLDER_ADULT_65_PLUS";
  householdSize: number;
  hasContactChannel: boolean;
  redactedNarrativeSummary: string;
  scrubbedAtIso: string;
}

const PHONE_REGEX = /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g;
const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const SSN_REGEX = /\b\d{3}-\d{2}-\d{4}\b/g;
const STREET_NUMBER_REGEX =
  /\b\d{1,6}\s+(?:[A-Za-z0-9]+\s+){1,4}(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Dr|Drive|Ln|Lane|Ct|Court|Way|Pkwy|Parkway)\b\.?/gi;

export function deriveResidentPseudonym(
  legalName: string,
  dateOfBirthIso: string,
  hmacSaltSecret: string
): string {
  const normalized = `${legalName.trim().toLowerCase()}|${dateOfBirthIso.trim()}`;
  const digest = createHmac("sha256", hmacSaltSecret)
    .update(normalized)
    .digest("hex");
  return `res_${digest.slice(0, 24)}`;
}

function classifyAgeBracket(
  dateOfBirthIso: string,
  referenceDateIso: string
): "MINOR_UNDER_18" | "ADULT_18_64" | "OLDER_ADULT_65_PLUS" {
  const dobMs = Date.parse(dateOfBirthIso);
  const refMs = Date.parse(referenceDateIso);
  if (Number.isNaN(dobMs) || Number.isNaN(refMs)) {
    return "ADULT_18_64";
  }
  const ageYears = (refMs - dobMs) / (1000 * 60 * 60 * 24 * 365.25);
  if (ageYears < 18) return "MINOR_UNDER_18";
  if (ageYears >= 65) return "OLDER_ADULT_65_PLUS";
  return "ADULT_18_64";
}

export function redactFreeTextPii(
  rawText: string | undefined,
  residentLegalName: string
): string {
  if (!rawText || !rawText.trim()) return "";

  let sanitized = rawText
    .replace(SSN_REGEX, "[REDACTED_SSN]")
    .replace(PHONE_REGEX, "[REDACTED_PHONE]")
    .replace(EMAIL_REGEX, "[REDACTED_EMAIL]")
    .replace(STREET_NUMBER_REGEX, "[REDACTED_ADDRESS]");

  const nameTokens = residentLegalName
    .split(/\s+/)
    .map((t) => t.trim())
    .filter((t) => t.length >= 2);

  for (const token of nameTokens) {
    const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    sanitized = sanitized.replace(
      new RegExp(`\\b${escaped}\\b`, "gi"),
      "[REDACTED_NAME]"
    );
  }

  return sanitized.trim();
}

export function scrubIntakeForCrossAgencyRelay(
  raw: RawResidentIntakeRecord,
  hmacSaltSecret: string,
  auditLog: TamperEvidentAuditLog,
  actorId: string,
  nowIso: string = new Date().toISOString()
): ScrubbedResidentEnvelope {
  const residentPseudonymRef = deriveResidentPseudonym(
    raw.residentLegalName,
    raw.dateOfBirthIso,
    hmacSaltSecret
  );

  const zipDigits = raw.zipCode.replace(/\D/g, "");
  const zipPrefixThree = zipDigits.slice(0, 3).padEnd(3, "0");

  const scrubbed: ScrubbedResidentEnvelope = {
    residentPseudonymRef,
    jurisdictionCounty: raw.county.trim(),
    jurisdictionState: raw.stateCode.trim().toUpperCase(),
    zipPrefixThree,
    ageBracket: classifyAgeBracket(raw.dateOfBirthIso, nowIso),
    householdSize: Math.max(1, Math.floor(raw.householdSize)),
    hasContactChannel: Boolean(
      (raw.phoneNumber && raw.phoneNumber.trim()) ||
        (raw.emailAddress && raw.emailAddress.trim())
    ),
    redactedNarrativeSummary: redactFreeTextPii(
      raw.narrativeNotes,
      raw.residentLegalName
    ),
    scrubbedAtIso: nowIso,
  };

  auditLog.append(
    actorId,
    "PII_SCRUB_ENVELOPE_GENERATED",
    residentPseudonymRef,
    nowIso
  );

  return scrubbed;
}
