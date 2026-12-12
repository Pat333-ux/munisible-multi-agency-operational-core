import { TamperEvidentAuditLog } from "../audit/auditLog";
import { ConsentGrant, SensitivityLevel } from "../types/domain";

export type OversightFindingType =
  | "CONSENT_SCOPE_OR_EXPIRY_GAP"
  | "SENSITIVE_DATA_OVEREXPOSURE_RISK"
  | "STALE_UNRESOLVED_REFERRAL"
  | "DECLINE_OR_UNRESOLVED_IMBALANCE";

export interface ReferralSnapshotForOversight {
  referralId: string;
  residentRef: string;
  targetAgencyId: string;
  serviceCategory: string;
  sensitivityLevel: SensitivityLevel;
  state: string;
  createdAtIso: string;
  updatedAtIso: string;
}

export interface OversightFinding {
  findingId: string;
  findingType: OversightFindingType;
  severity: "INFO" | "WARNING" | "HIGH";
  entityId: string;
  agencyId?: string;
  serviceCategory?: string;
  summary: string;
  recommendedRemediation: string;
}

export interface CivilRightsOversightReport {
  evaluatedAtIso: string;
  totalReferralsReviewed: number;
  totalActiveGrantsReviewed: number;
  findingsCount: number;
  highSeverityCount: number;
  findings: OversightFinding[];
}

const STALE_REFERRAL_MAX_DAYS = 14;

export function runCivilRightsAndEquityOversight(params: {
  referrals: ReferralSnapshotForOversight[];
  consentGrants: ConsentGrant[];
  auditLog: TamperEvidentAuditLog;
  actorId: string;
  nowIso?: string;
  staleThresholdDays?: number;
}): CivilRightsOversightReport {
  const nowIso = params.nowIso ?? new Date().toISOString();
  const nowMs = Date.parse(nowIso);
  const staleDays = params.staleThresholdDays ?? STALE_REFERRAL_MAX_DAYS;
  const staleThresholdMs = staleDays * 24 * 60 * 60 * 1000;

  const findings: OversightFinding[] = [];
  const agencyTotals = new Map<string, number>();
  const agencyNonResolved = new Map<string, number>();

  for (const ref of params.referrals) {
    agencyTotals.set(ref.targetAgencyId, (agencyTotals.get(ref.targetAgencyId) ?? 0) + 1);

    const isNonResolved =
      ref.state === "DECLINED" || ref.state === "CLOSED_UNRESOLVED";
    if (isNonResolved) {
      agencyNonResolved.set(
        ref.targetAgencyId,
        (agencyNonResolved.get(ref.targetAgencyId) ?? 0) + 1
      );
    }

    // 1. Check for active/valid consent grant covering this resident + agency + sensitivity
    const hasCoveringGrant = params.consentGrants.some((g) => {
      if (g.residentRef !== ref.residentRef) return false;
      if (g.agencyId !== ref.targetAgencyId) return false;
      if (g.revokedAt) return false;
      const expMs = Date.parse(g.expiresAt);
      if (Number.isNaN(expMs) || expMs <= nowMs) return false;

      if (ref.sensitivityLevel === "SENSITIVE_SUD") {
        return g.sensitivityLevel === "SENSITIVE_SUD";
      }
      if (ref.sensitivityLevel === "PROTECTED_HEALTH") {
        return (
          g.sensitivityLevel === "PROTECTED_HEALTH" ||
          g.sensitivityLevel === "SENSITIVE_SUD"
        );
      }
      return true;
    });

    if (!hasCoveringGrant && ref.state !== "CREATED") {
      findings.push({
        findingId: `fnd-consent-${ref.referralId}`,
        findingType:
          ref.sensitivityLevel === "SENSITIVE_SUD"
            ? "SENSITIVE_DATA_OVEREXPOSURE_RISK"
            : "CONSENT_SCOPE_OR_EXPIRY_GAP",
        severity: ref.sensitivityLevel === "SENSITIVE_SUD" ? "HIGH" : "WARNING",
        entityId: ref.referralId,
        agencyId: ref.targetAgencyId,
        serviceCategory: ref.serviceCategory,
        summary: `Referral ${ref.referralId} is in state ${ref.state} without a currently valid, non-revoked consent grant at sensitivity ${ref.sensitivityLevel}.`,
        recommendedRemediation:
          "Freeze further data disclosure, verify resident consent status, and log a human-review check.",
      });
    }

    // 2. Flag referrals stuck in non-terminal active states past stale threshold
    const isTerminal =
      ref.state === "OUTCOME_VERIFIED" ||
      ref.state === "CLOSED_UNRESOLVED" ||
      ref.state === "DECLINED";
    const updatedMs = Date.parse(ref.updatedAtIso);
    if (!isTerminal && !Number.isNaN(updatedMs) && nowMs - updatedMs >= staleThresholdMs) {
      findings.push({
        findingId: `fnd-stale-${ref.referralId}`,
        findingType: "STALE_UNRESOLVED_REFERRAL",
        severity: "WARNING",
        entityId: ref.referralId,
        agencyId: ref.targetAgencyId,
        serviceCategory: ref.serviceCategory,
        summary: `Referral ${ref.referralId} has remained in ${ref.state} for at least ${staleDays} days without resolution or documented follow-up.`,
        recommendedRemediation:
          "Assign a coordinator follow-up or open a human review task to prevent resident drop-off.",
      });
    }
  }

  // 3. Detect elevated decline or unresolved-closure rates across agencies
  for (const [agencyId, total] of agencyTotals.entries()) {
    const nonResolved = agencyNonResolved.get(agencyId) ?? 0;
    if (total >= 5) {
      const rate = nonResolved / total;
      if (rate >= 0.5) {
        findings.push({
          findingId: `fnd-imbalance-${agencyId}`,
          findingType: "DECLINE_OR_UNRESOLVED_IMBALANCE",
          severity: "HIGH",
          entityId: agencyId,
          agencyId,
          summary: `Agency ${agencyId} has ${nonResolved} of ${total} referrals (${Math.round(rate * 100)}%) ending in DECLINED or CLOSED_UNRESOLVED.`,
          recommendedRemediation:
            "Audit eligibility mismatches, referral routing rules, or service capacity bottlenecks with partner leadership.",
        });
      }
    }
  }

  const highSeverityCount = findings.filter((f) => f.severity === "HIGH").length;

  params.auditLog.append(
    params.actorId,
    "CIVIL_RIGHTS_OVERSIGHT_RUN",
    `findings=${findings.length}:high=${highSeverityCount}`,
    nowIso
  );

  return {
    evaluatedAtIso: nowIso,
    totalReferralsReviewed: params.referrals.length,
    totalActiveGrantsReviewed: params.consentGrants.filter(
      (g) => !g.revokedAt && Date.parse(g.expiresAt) > nowMs
    ).length,
    findingsCount: findings.length,
    highSeverityCount,
    findings,
  };
}
