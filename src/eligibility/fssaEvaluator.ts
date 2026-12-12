import { TamperEvidentAuditLog } from "../audit/auditLog";

export interface HouseholdEligibilityProfile {
  residentPseudonymRef: string;
  householdSize: number;
  grossMonthlyIncomeUsd: number;
  netMonthlyIncomeUsd?: number;
  liquidResourcesUsd?: number;
  hasElderlyOrDisabledMember: boolean;
  hasDependentChildrenUnder18: boolean;
  isPregnantMemberPresent?: boolean;
  facingUtilityShutoffOrHousingCrisis?: boolean;
  indianaResidentConfirmed: boolean;
}

export type BenefitProgramCode =
  | "INDIANA_SNAP"
  | "INDIANA_MEDICAID_HIP"
  | "INDIANA_TANF"
  | "INDIANA_LIHEAP_EAP"
  | "INDIANA_CCDF_CHILDCARE";

export interface ProgramScreeningOutcome {
  programCode: BenefitProgramCode;
  programName: string;
  screenedLikelyEligible: boolean;
  confidenceTier: "HIGH_RULE_MATCH" | "CONDITIONAL_REVIEW" | "UNLIKELY_OVER_LIMIT";
  matchedCriteria: string[];
  missingOrBlockingFactors: string[];
  recommendedRoutingAgencyId: string;
}

export interface FssaPreScreeningReport {
  residentPseudonymRef: string;
  evaluatedAtIso: string;
  federalPovertyLevelMonthlyBaselineUsd: number;
  estimatedFplPercentage: number;
  programOutcomes: ProgramScreeningOutcome[];
  advisoryDisclaimer: string;
}

/**
 * Baseline monthly Federal Poverty Level (FPL) estimation table (illustrative 2026 planning figures;
 * coordinators should sync exact annual HHS/Indiana FSSA updates via configuration).
 */
function estimateMonthlyFplUsd(householdSize: number): number {
  const safeSize = Math.max(1, Math.floor(householdSize));
  const firstPersonMonthly = 1305;
  const additionalPersonMonthly = 460;
  return firstPersonMonthly + (safeSize - 1) * additionalPersonMonthly;
}

export function evaluateIndianaFssaPreScreen(
  profile: HouseholdEligibilityProfile,
  auditLog: TamperEvidentAuditLog,
  actorId: string,
  nowIso: string = new Date().toISOString()
): FssaPreScreeningReport {
  const monthlyFpl = estimateMonthlyFplUsd(profile.householdSize);
  const fplPct = Math.round((profile.grossMonthlyIncomeUsd / monthlyFpl) * 1000) / 10;

  const outcomes: ProgramScreeningOutcome[] = [];

  // 1. Indiana SNAP (Supplemental Nutrition Assistance Program)
  {
    const grossLimitPct = profile.hasElderlyOrDisabledMember ? 200 : 130;
    const matched: string[] = [];
    const blocking: string[] = [];

    if (profile.indianaResidentConfirmed) {
      matched.push("Confirmed Indiana residency");
    } else {
      blocking.push("Indiana residency not yet confirmed");
    }

    if (fplPct <= grossLimitPct) {
      matched.push(
        `Gross income (${fplPct}% FPL) is within the ${grossLimitPct}% FPL screening threshold`
      );
    } else {
      blocking.push(
        `Gross income (${fplPct}% FPL) exceeds standard ${grossLimitPct}% FPL screening threshold`
      );
    }

    const eligible = blocking.length === 0;
    outcomes.push({
      programCode: "INDIANA_SNAP",
      programName: "Indiana SNAP (Food Assistance)",
      screenedLikelyEligible: eligible,
      confidenceTier: eligible ? "HIGH_RULE_MATCH" : "UNLIKELY_OVER_LIMIT",
      matchedCriteria: matched,
      missingOrBlockingFactors: blocking,
      recommendedRoutingAgencyId: "indiana-fssa-vigo",
    });
  }

  // 2. Indiana Medicaid / Healthy Indiana Plan (HIP)
  {
    const medicaidLimitPct =
      profile.hasDependentChildrenUnder18 || profile.isPregnantMemberPresent
        ? 213
        : 138;
    const matched: string[] = [];
    const blocking: string[] = [];

    if (profile.indianaResidentConfirmed) {
      matched.push("Confirmed Indiana residency");
    } else {
      blocking.push("Indiana residency not yet confirmed");
    }

    if (fplPct <= medicaidLimitPct) {
      matched.push(
        `Household income (${fplPct}% FPL) falls within the ${medicaidLimitPct}% FPL screening band`
      );
    } else {
      blocking.push(
        `Household income (${fplPct}% FPL) exceeds the ${medicaidLimitPct}% FPL MAGI screening band`
      );
    }

    const eligible = blocking.length === 0;
    outcomes.push({
      programCode: "INDIANA_MEDICAID_HIP",
      programName: "Indiana Medicaid / Healthy Indiana Plan (HIP)",
      screenedLikelyEligible: eligible,
      confidenceTier: eligible ? "HIGH_RULE_MATCH" : "UNLIKELY_OVER_LIMIT",
      matchedCriteria: matched,
      missingOrBlockingFactors: blocking,
      recommendedRoutingAgencyId: "indiana-fssa-vigo",
    });
  }

  // 3. Indiana LIHEAP / Energy Assistance Program (EAP)
  {
    const matched: string[] = [];
    const blocking: string[] = [];

    if (profile.indianaResidentConfirmed) {
      matched.push("Confirmed Indiana residency");
    } else {
      blocking.push("Indiana residency not yet confirmed");
    }

    if (fplPct <= 150) {
      matched.push(`Gross income (${fplPct}% FPL) meets the 150% FPL utility assistance threshold`);
    } else {
      blocking.push(`Gross income (${fplPct}% FPL) exceeds the 150% FPL threshold`);
    }

    if (profile.facingUtilityShutoffOrHousingCrisis) {
      matched.push("Flagged for urgent utility shutoff or housing crisis priority");
    }

    const eligible = blocking.length === 0;
    outcomes.push({
      programCode: "INDIANA_LIHEAP_EAP",
      programName: "Indiana Energy Assistance Program (LIHEAP / EAP)",
      screenedLikelyEligible: eligible,
      confidenceTier: eligible
        ? profile.facingUtilityShutoffOrHousingCrisis
          ? "HIGH_RULE_MATCH"
          : "CONDITIONAL_REVIEW"
        : "UNLIKELY_OVER_LIMIT",
      matchedCriteria: matched,
      missingOrBlockingFactors: blocking,
      recommendedRoutingAgencyId: "thrive-west-central",
    });
  }

  // 4. Indiana TANF (Temporary Assistance for Needy Families)
  {
    const matched: string[] = [];
    const blocking: string[] = [];

    if (!profile.indianaResidentConfirmed) {
      blocking.push("Indiana residency not yet confirmed");
    }
    if (!profile.hasDependentChildrenUnder18 && !profile.isPregnantMemberPresent) {
      blocking.push("Requires dependent child under 18 or verified pregnancy in household");
    } else {
      matched.push("Household composition meets dependent child/pregnancy requirement");
    }

    if (fplPct <= 50) {
      matched.push(`Gross income (${fplPct}% FPL) falls within deep-poverty cash assistance screening range`);
    } else {
      blocking.push(`Gross income (${fplPct}% FPL) typically exceeds Indiana TANF cash assistance limits`);
    }

    const eligible = blocking.length === 0;
    outcomes.push({
      programCode: "INDIANA_TANF",
      programName: "Indiana TANF Cash Assistance",
      screenedLikelyEligible: eligible,
      confidenceTier: eligible ? "CONDITIONAL_REVIEW" : "UNLIKELY_OVER_LIMIT",
      matchedCriteria: matched,
      missingOrBlockingFactors: blocking,
      recommendedRoutingAgencyId: "indiana-fssa-vigo",
    });
  }

  // 5. Indiana CCDF (Child Care and Development Fund)
  {
    const matched: string[] = [];
    const blocking: string[] = [];

    if (!profile.indianaResidentConfirmed) {
      blocking.push("Indiana residency not yet confirmed");
    }
    if (!profile.hasDependentChildrenUnder18) {
      blocking.push("Requires dependent child under age 13 (or under 18 with documented special needs)");
    } else {
      matched.push("Household includes dependent children");
    }

    if (fplPct <= 150) {
      matched.push(`Gross income (${fplPct}% FPL) meets initial CCDF voucher screening threshold`);
    } else {
      blocking.push(`Gross income (${fplPct}% FPL) exceeds initial 150% FPL CCDF screening threshold`);
    }

    const eligible = blocking.length === 0;
    outcomes.push({
      programCode: "INDIANA_CCDF_CHILDCARE",
      programName: "Indiana CCDF Child Care Voucher Assistance",
      screenedLikelyEligible: eligible,
      confidenceTier: eligible ? "CONDITIONAL_REVIEW" : "UNLIKELY_OVER_LIMIT",
      matchedCriteria: matched,
      missingOrBlockingFactors: blocking,
      recommendedRoutingAgencyId: "indiana-fssa-vigo",
    });
  }

  auditLog.append(
    actorId,
    "FSSA_PRESCREEN_EVALUATED",
    profile.residentPseudonymRef,
    nowIso
  );

  return {
    residentPseudonymRef: profile.residentPseudonymRef,
    evaluatedAtIso: nowIso,
    federalPovertyLevelMonthlyBaselineUsd: monthlyFpl,
    estimatedFplPercentage: fplPct,
    programOutcomes: outcomes,
    advisoryDisclaimer:
      "Advisory pre-screening only. Final statutory eligibility determinations remain exclusively under the authority of the Indiana Family and Social Services Administration (FSSA) and designated administering agencies.",
  };
}
