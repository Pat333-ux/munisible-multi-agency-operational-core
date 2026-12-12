import { TamperEvidentAuditLog } from "../audit/auditLog";
import { SensitivityLevel } from "../types/domain";

export type AgencyParticipationStatus =
  | "PROSPECTIVE"
  | "MOU_PENDING"
  | "ACTIVE"
  | "SUSPENDED";

export type IntegrationChannel =
  | "WEBHOOK_JSON"
  | "MAGIC_LINK_PORTAL"
  | "BATCH_SFTP"
  | "MANUAL_COORDINATOR_HANDOFF";

export interface AgencyPartnerProfile {
  agencyId: string;
  legalName: string;
  jurisdiction: string;
  participationStatus: AgencyParticipationStatus;
  mouExecutedAtIso?: string;
  dsaExecutedAtIso?: string;
  supportedCategories: string[];
  maxAuthorizedSensitivity: SensitivityLevel;
  integrationChannel: IntegrationChannel;
  webhookEndpointUrl?: string;
  primaryContactRole: string;
  updatedAtIso: string;
}

const SENSITIVITY_RANK: Record<SensitivityLevel, number> = {
  STANDARD: 1,
  PROTECTED_HEALTH: 2,
  SENSITIVE_SUD: 3,
};

export class AgencyRegistryService {
  private readonly agencies = new Map<string, AgencyPartnerProfile>();

  constructor(private readonly auditLog: TamperEvidentAuditLog) {}

  public registerOrUpdateAgency(
    profile: AgencyPartnerProfile,
    actorId: string
  ): AgencyPartnerProfile {
    if (
      profile.participationStatus === "ACTIVE" &&
      (!profile.mouExecutedAtIso || !profile.dsaExecutedAtIso)
    ) {
      throw new Error(
        `Agency ${profile.agencyId} cannot be marked ACTIVE without both mouExecutedAtIso and dsaExecutedAtIso.`
      );
    }

    if (
      profile.integrationChannel === "WEBHOOK_JSON" &&
      !profile.webhookEndpointUrl
    ) {
      throw new Error(
        `Agency ${profile.agencyId} configured for WEBHOOK_JSON requires a webhookEndpointUrl.`
      );
    }

    this.agencies.set(profile.agencyId, { ...profile });
    this.auditLog.append(
      actorId,
      `AGENCY_REGISTRY_${profile.participationStatus}`,
      profile.agencyId,
      profile.updatedAtIso
    );

    return { ...profile };
  }

  public getAgency(agencyId: string): AgencyPartnerProfile | undefined {
    const found = this.agencies.get(agencyId);
    return found ? { ...found } : undefined;
  }

  public verifyRoutingEligibility(params: {
    agencyId: string;
    serviceCategory: string;
    requiredSensitivity: SensitivityLevel;
  }): { eligible: boolean; reason: string; agency?: AgencyPartnerProfile } {
    const agency = this.agencies.get(params.agencyId);
    if (!agency) {
      return {
        eligible: false,
        reason: `Agency ${params.agencyId} is not registered in the Municipal Task Force directory.`,
      };
    }

    if (agency.participationStatus !== "ACTIVE") {
      return {
        eligible: false,
        reason: `Agency ${params.agencyId} has status ${agency.participationStatus}; formal ACTIVE participation is required before routing live referrals.`,
        agency,
      };
    }

    if (!agency.supportedCategories.includes(params.serviceCategory)) {
      return {
        eligible: false,
        reason: `Agency ${params.agencyId} does not accept service category ${params.serviceCategory}.`,
        agency,
      };
    }

    if (
      SENSITIVITY_RANK[agency.maxAuthorizedSensitivity] <
      SENSITIVITY_RANK[params.requiredSensitivity]
    ) {
      return {
        eligible: false,
        reason: `Agency ${params.agencyId} is cleared up to ${agency.maxAuthorizedSensitivity}, which is below required sensitivity ${params.requiredSensitivity}.`,
        agency,
      };
    }

    return {
      eligible: true,
      reason: "Agency is ACTIVE, authorized for service category, and cleared for data sensitivity.",
      agency,
    };
  }

  public findEligibleAgencies(
    serviceCategory: string,
    requiredSensitivity: SensitivityLevel
  ): AgencyPartnerProfile[] {
    const matches: AgencyPartnerProfile[] = [];
    for (const agency of this.agencies.values()) {
      const check = this.verifyRoutingEligibility({
        agencyId: agency.agencyId,
        serviceCategory,
        requiredSensitivity,
      });
      if (check.eligible) {
        matches.push({ ...agency });
      }
    }
    return matches.sort((a, b) => a.agencyId.localeCompare(b.agencyId));
  }

  public listAll(): AgencyPartnerProfile[] {
    return Array.from(this.agencies.values())
      .map((a) => ({ ...a }))
      .sort((a, b) => a.agencyId.localeCompare(b.agencyId));
  }
}
