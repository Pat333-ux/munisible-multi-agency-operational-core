import { createHmac } from "node:crypto";
import { TamperEvidentAuditLog } from "../audit/auditLog";
import { processIntakeReferral } from "../intake/intakeService";
import {
  ConsentGrant,
  ReferralRecord,
  SensitivityLevel,
} from "../types/domain";

export interface BeastFamilyFirstNeed {
  needId: string;
  category:
    | "HOUSING"
    | "FOOD_SECURITY"
    | "BEHAVIORAL_HEALTH"
    | "CHILDCARE"
    | "BENEFITS_FSSA"
    | "CRISIS_STABILIZATION";
  urgency: "ROUTINE" | "PRIORITY" | "URGENT";
  purposeCode: string;
  sensitivityLevel: SensitivityLevel;
  recommendedAgencyId: string;
}

export interface BeastFamilyFirstPacket {
  packetId: string;
  curriculumWeek?: number;
  residentPseudonymRef: string;
  coordinatorActorId: string;
  issuedAtIso: string;
  needs: BeastFamilyFirstNeed[];
}

export interface OutboxRelayEnvelope {
  eventId: string;
  eventType: "MUNISIBLE_REFERRAL_DISPATCHED";
  referralId: string;
  targetAgencyId: string;
  serviceCategory: string;
  urgency: "ROUTINE" | "PRIORITY" | "URGENT";
  issuedAtIso: string;
  hmacSignature: string;
}

export interface BeastSyncResult {
  packetId: string;
  processedCount: number;
  dispatchedReferrals: ReferralRecord[];
  blockedReferrals: Array<{
    referralId: string;
    targetAgencyId: string;
    reason: string;
  }>;
  outboxEnvelopes: OutboxRelayEnvelope[];
}

function signOutboxPayload(payloadJson: string, secret: string): string {
  return `sha256=${createHmac("sha256", secret).update(payloadJson).digest("hex")}`;
}

export function ingestBeastFamilyFirstPacket(
  packet: BeastFamilyFirstPacket,
  activeGrants: ConsentGrant[],
  auditLog: TamperEvidentAuditLog,
  signingSecret: string
): BeastSyncResult {
  const dispatchedReferrals: ReferralRecord[] = [];
  const blockedReferrals: Array<{
    referralId: string;
    targetAgencyId: string;
    reason: string;
  }> = [];
  const outboxEnvelopes: OutboxRelayEnvelope[] = [];

  auditLog.append(
    packet.coordinatorActorId,
    "BEAST_FF_PACKET_RECEIVED",
    packet.packetId,
    packet.issuedAtIso
  );

  for (const need of packet.needs) {
    const referralId = `${packet.packetId}-${need.needId}`;

    const outcome = processIntakeReferral(
      {
        referralId,
        residentRef: packet.residentPseudonymRef,
        targetAgencyId: need.recommendedAgencyId,
        serviceCategory: need.category,
        sensitivityLevel: need.sensitivityLevel,
        purpose: need.purposeCode,
        grants: activeGrants,
        actorId: packet.coordinatorActorId,
        nowIso: packet.issuedAtIso,
      },
      auditLog
    );

    if (!outcome.consentAllowed) {
      blockedReferrals.push({
        referralId,
        targetAgencyId: need.recommendedAgencyId,
        reason: outcome.consentReason,
      });
      continue;
    }

    dispatchedReferrals.push(outcome.referral);

    const unsignedEnvelope = {
      eventId: `evt-${referralId}`,
      eventType: "MUNISIBLE_REFERRAL_DISPATCHED" as const,
      referralId: outcome.referral.referralId,
      targetAgencyId: outcome.referral.targetAgencyId,
      serviceCategory: outcome.referral.serviceCategory,
      urgency: need.urgency,
      issuedAtIso: packet.issuedAtIso,
    };

    const hmacSignature = signOutboxPayload(
      JSON.stringify(unsignedEnvelope),
      signingSecret
    );

    outboxEnvelopes.push({
      ...unsignedEnvelope,
      hmacSignature,
    });
  }

  return {
    packetId: packet.packetId,
    processedCount: packet.needs.length,
    dispatchedReferrals,
    blockedReferrals,
    outboxEnvelopes,
  };
}
