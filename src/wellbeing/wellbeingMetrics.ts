import { ReferralRecord } from "../types/domain";

export interface TimedReferralRecord extends ReferralRecord {
  createdAt: string;
  acknowledgedAt?: string;
  resolvedAt?: string;
  urgency: "ROUTINE" | "PRIORITY" | "URGENT";
}

export interface AgencyPerformanceSummary {
  agencyId: string;
  totalReferrals: number;
  acknowledgedCount: number;
  acceptedCount: number;
  declinedCount: number;
  serviceDeliveredCount: number;
  outcomeVerifiedCount: number;
  closedUnresolvedCount: number;
  verifiedResolutionRatePct: number;
  urgentAckSlaCompliancePct: number;
  standardAckSlaCompliancePct: number;
  averageAckHours: number | null;
}

export interface IndianaWellbeingReport {
  generatedAtIso: string;
  totalReferralsEvaluated: number;
  overallVerifiedResolutionRatePct: number;
  overallSlaCompliancePct: number;
  unresolvedActiveBacklog: number;
  byCategory: Record<
    string,
    {
      total: number;
      verifiedResolved: number;
      unresolvedClosed: number;
      inProgress: number;
      resolutionRatePct: number;
    }
  >;
  byAgency: AgencyPerformanceSummary[];
}

const URGENT_ACK_TARGET_HOURS = 1;
const STANDARD_ACK_TARGET_HOURS = 24;

function hoursBetween(startIso: string, endIso: string): number {
  const startMs = Date.parse(startIso);
  const endMs = Date.parse(endIso);
  if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs < startMs) {
    return 0;
  }
  return (endMs - startMs) / (1000 * 60 * 60);
}

function roundPct(numerator: number, denominator: number): number {
  if (denominator <= 0) return 0;
  return Math.round((numerator / denominator) * 1000) / 10;
}

export function evaluateIndianaWellbeingMetrics(
  records: TimedReferralRecord[],
  nowIso: string = new Date().toISOString()
): IndianaWellbeingReport {
  const byCategory: IndianaWellbeingReport["byCategory"] = {};
  const agencyBuckets = new Map<string, TimedReferralRecord[]>();

  let totalVerified = 0;
  let totalClosed = 0;
  let totalUnresolvedBacklog = 0;
  let totalAckEvaluated = 0;
  let totalAckWithinSla = 0;

  for (const rec of records) {
    // Group by service category
    if (!byCategory[rec.serviceCategory]) {
      byCategory[rec.serviceCategory] = {
        total: 0,
        verifiedResolved: 0,
        unresolvedClosed: 0,
        inProgress: 0,
        resolutionRatePct: 0,
      };
    }

    const cat = byCategory[rec.serviceCategory];
    cat.total += 1;

    if (rec.state === "OUTCOME_VERIFIED") {
      cat.verifiedResolved += 1;
      totalVerified += 1;
      totalClosed += 1;
    } else if (rec.state === "CLOSED_UNRESOLVED" || rec.state === "DECLINED") {
      cat.unresolvedClosed += 1;
      totalClosed += 1;
    } else {
      cat.inProgress += 1;
      totalUnresolvedBacklog += 1;
    }

    // Group by agency
    const list = agencyBuckets.get(rec.targetAgencyId) ?? [];
    list.push(rec);
    agencyBuckets.set(rec.targetAgencyId, list);
  }

  for (const categoryKey of Object.keys(byCategory)) {
    const cat = byCategory[categoryKey];
    const closedInCat = cat.verifiedResolved + cat.unresolvedClosed;
    cat.resolutionRatePct = roundPct(cat.verifiedResolved, closedInCat);
  }

  const byAgency: AgencyPerformanceSummary[] = [];

  for (const [agencyId, items] of agencyBuckets.entries()) {
    let acknowledgedCount = 0;
    let acceptedCount = 0;
    let declinedCount = 0;
    let serviceDeliveredCount = 0;
    let outcomeVerifiedCount = 0;
    let closedUnresolvedCount = 0;

    let urgentTotal = 0;
    let urgentWithinSla = 0;
    let standardTotal = 0;
    let standardWithinSla = 0;
    let ackHoursSum = 0;

    for (const item of items) {
      if (item.state === "ACCEPTED") acceptedCount += 1;
      if (item.state === "DECLINED") declinedCount += 1;
      if (item.state === "SERVICE_DELIVERED") serviceDeliveredCount += 1;
      if (item.state === "OUTCOME_VERIFIED") outcomeVerifiedCount += 1;
      if (item.state === "CLOSED_UNRESOLVED") closedUnresolvedCount += 1;

      if (item.acknowledgedAt) {
        acknowledgedCount += 1;
        const elapsed = hoursBetween(item.createdAt, item.acknowledgedAt);
        ackHoursSum += elapsed;
        totalAckEvaluated += 1;

        if (item.urgency === "URGENT") {
          urgentTotal += 1;
          if (elapsed <= URGENT_ACK_TARGET_HOURS) {
            urgentWithinSla += 1;
            totalAckWithinSla += 1;
          }
        } else {
          standardTotal += 1;
          if (elapsed <= STANDARD_ACK_TARGET_HOURS) {
            standardWithinSla += 1;
            totalAckWithinSla += 1;
          }
        }
      }
    }

    const closedCases =
      outcomeVerifiedCount + closedUnresolvedCount + declinedCount;

    byAgency.push({
      agencyId,
      totalReferrals: items.length,
      acknowledgedCount,
      acceptedCount,
      declinedCount,
      serviceDeliveredCount,
      outcomeVerifiedCount,
      closedUnresolvedCount,
      verifiedResolutionRatePct: roundPct(outcomeVerifiedCount, closedCases),
      urgentAckSlaCompliancePct: roundPct(urgentWithinSla, urgentTotal),
      standardAckSlaCompliancePct: roundPct(standardWithinSla, standardTotal),
      averageAckHours:
        acknowledgedCount > 0
          ? Math.round((ackHoursSum / acknowledgedCount) * 10) / 10
          : null,
    });
  }

  byAgency.sort((a, b) => a.agencyId.localeCompare(b.agencyId));

  return {
    generatedAtIso: nowIso,
    totalReferralsEvaluated: records.length,
    overallVerifiedResolutionRatePct: roundPct(totalVerified, totalClosed),
    overallSlaCompliancePct: roundPct(totalAckWithinSla, totalAckEvaluated),
    unresolvedActiveBacklog: totalUnresolvedBacklog,
    byCategory,
    byAgency,
  };
}
