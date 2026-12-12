import { TamperEvidentAuditLog } from "../audit/auditLog";
import { MagicLinkAgencyResponderService } from "../adapters/magicLinkPortal";
import {
  evaluateIndianaFssaPreScreen,
  FssaPreScreeningReport,
  HouseholdEligibilityProfile,
} from "../eligibility/fssaEvaluator";
import {
  runCivilRightsAndEquityOversight,
  CivilRightsOversightReport,
} from "../governance/civilRightsOversight";
import {
  BeastFamilyFirstPacket,
  ingestBeastFamilyFirstPacket,
} from "../integrations/beastFamilyFirst";
import {
  TransactionalOutboxDispatcher,
  WebhookTransport,
} from "../outbox/outboxWorker";
import {
  RawResidentIntakeRecord,
  scrubIntakeForCrossAgencyRelay,
  ScrubbedResidentEnvelope,
} from "../privacy/piiScrubber";
import {
  AgencyPartnerProfile,
  AgencyRegistryService,
} from "../registry/agencyRegistry";
import { HumanReviewQueueService } from "../review/humanReviewQueue";
import {
  Eip712IntakeVerifier,
  SignatureRecoveryFn,
  SignedIntakeSubmission,
} from "../security/eip712Verifier";
import {
  ConsentGrant,
  ReferralRecord,
  ReferralState,
} from "../types/domain";
import { transitionReferral } from "../referrals/referralEngine";
import {
  evaluateIndianaWellbeingMetrics,
  IndianaWellbeingReport,
  TimedReferralRecord,
} from "../wellbeing/wellbeingMetrics";

export interface PlatformCoordinatorConfig {
  webhookSigningSecret: string;
  piiHmacSaltSecret: string;
  magicLinkPortalBaseUrl: string;
  magicLinkSigningSecret: string;
  recoverEip712Signer: SignatureRecoveryFn;
  webhookTransport: WebhookTransport;
}

export interface CoordinatedIntakeRequest {
  rawResident: RawResidentIntakeRecord;
  signedAttestation: SignedIntakeSubmission;
  householdProfile?: Omit<HouseholdEligibilityProfile, "residentPseudonymRef">;
  familyFirstPacket: Omit<BeastFamilyFirstPacket, "residentPseudonymRef">;
  actorId: string;
  nowIso?: string;
}

export interface CoordinatedIntakeOutcome {
  scrubbedEnvelope: ScrubbedResidentEnvelope;
  fssaPreScreen?: FssaPreScreeningReport;
  dispatchedReferrals: ReferralRecord[];
  heldForHumanReviewTaskIds: string[];
  blockedReferrals: Array<{
    referralId: string;
    targetAgencyId: string;
    reason: string;
  }>;
  issuedMagicLinks: Array<{
    referralId: string;
    targetAgencyId: string;
    responderUrl: string;
    expiresAtIso: string;
  }>;
}

export class MunisibleOperationalCoordinator {
  public readonly auditLog: TamperEvidentAuditLog;
  public readonly agencyRegistry: AgencyRegistryService;
  public readonly reviewQueue: HumanReviewQueueService;
  public readonly eip712Verifier: Eip712IntakeVerifier;
  public readonly outboxDispatcher: TransactionalOutboxDispatcher;
  public readonly magicLinkService: MagicLinkAgencyResponderService;

  private readonly consentGrants = new Map<string, ConsentGrant>();
  private readonly referrals = new Map<string, TimedReferralRecord>();

  constructor(private readonly config: PlatformCoordinatorConfig) {
    this.auditLog = new TamperEvidentAuditLog();
    this.agencyRegistry = new AgencyRegistryService(this.auditLog);
    this.reviewQueue = new HumanReviewQueueService(this.auditLog);
    this.eip712Verifier = new Eip712IntakeVerifier(
      this.auditLog,
      this.config.recoverEip712Signer
    );
    this.outboxDispatcher = new TransactionalOutboxDispatcher(
      this.config.webhookSigningSecret,
      this.config.webhookTransport,
      this.auditLog
    );
    this.magicLinkService = new MagicLinkAgencyResponderService(
      this.config.magicLinkPortalBaseUrl,
      this.config.magicLinkSigningSecret,
      this.auditLog
    );
  }

  public registerAgency(
    profile: AgencyPartnerProfile,
    actorId: string
  ): AgencyPartnerProfile {
    return this.agencyRegistry.registerOrUpdateAgency(profile, actorId);
  }

  public registerConsentGrant(
    grant: ConsentGrant,
    actorId: string,
    nowIso: string = new Date().toISOString()
  ): ConsentGrant {
    this.consentGrants.set(grant.grantId, { ...grant });
    this.auditLog.append(actorId, "CONSENT_GRANT_RECORDED", grant.grantId, nowIso);
    return { ...grant };
  }

  public revokeConsentGrant(
    grantId: string,
    actorId: string,
    revokedAtIso: string = new Date().toISOString()
  ): ConsentGrant {
    const existing = this.consentGrants.get(grantId);
    if (!existing) {
      throw new Error(`Consent grant ${grantId} not found.`);
    }
    const updated: ConsentGrant = {
      ...existing,
      revokedAt: revokedAtIso,
    };
    this.consentGrants.set(grantId, updated);
    this.auditLog.append(actorId, "CONSENT_GRANT_REVOKED", grantId, revokedAtIso);
    return { ...updated };
  }

  public executeCoordinatedIntake(
    request: CoordinatedIntakeRequest
  ): CoordinatedIntakeOutcome {
    const nowIso = request.nowIso ?? new Date().toISOString();
    const nowEpochSec = Math.floor(Date.parse(nowIso) / 1000);

    // Step 1: Verify EIP-712 structured intake signature & consume nonce
    const sigCheck = this.eip712Verifier.verifyAndConsume(
      request.signedAttestation,
      nowEpochSec
    );
    if (!sigCheck.valid) {
      throw new Error(`Intake signature rejected: ${sigCheck.reason}`);
    }

    // Step 2: Scrub PII and derive deterministic resident pseudonym
    const scrubbedEnvelope = scrubIntakeForCrossAgencyRelay(
      request.rawResident,
      this.config.piiHmacSaltSecret,
      this.auditLog,
      request.actorId,
      nowIso
    );

    if (
      request.signedAttestation.residentRef !==
      scrubbedEnvelope.residentPseudonymRef
    ) {
      throw new Error(
        "Signed attestation residentRef does not match derived PII-scrubbed pseudonym."
      );
    }

    // Step 3: Optional Indiana FSSA benefit pre-screening
    let fssaPreScreen: FssaPreScreeningReport | undefined;
    if (request.householdProfile) {
      fssaPreScreen = evaluateIndianaFssaPreScreen(
        {
          ...request.householdProfile,
          residentPseudonymRef: scrubbedEnvelope.residentPseudonymRef,
        },
        this.auditLog,
        request.actorId,
        nowIso
      );
    }

    // Step 4: Verify agency registry eligibility before dispatching packet needs
    const authorizedNeeds = [];
    const blockedReferrals: CoordinatedIntakeOutcome["blockedReferrals"] = [];

    for (const need of request.familyFirstPacket.needs) {
      const referralId = `${request.familyFirstPacket.packetId}-${need.needId}`;
      const eligibility = this.agencyRegistry.verifyRoutingEligibility({
        agencyId: need.recommendedAgencyId,
        serviceCategory: need.category,
        requiredSensitivity: need.sensitivityLevel,
      });

      if (!eligibility.eligible) {
        blockedReferrals.push({
          referralId,
          targetAgencyId: need.recommendedAgencyId,
          reason: eligibility.reason,
        });
        this.auditLog.append(
          request.actorId,
          "AGENCY_ROUTING_BLOCKED",
          referralId,
          nowIso
        );
        continue;
      }

      authorizedNeeds.push(need);
    }

    // Step 5: Run consent-gated BEAST Family First intake decomposition
    const syncResult = ingestBeastFamilyFirstPacket(
      {
        ...request.familyFirstPacket,
        residentPseudonymRef: scrubbedEnvelope.residentPseudonymRef,
        needs: authorizedNeeds,
      },
      Array.from(this.consentGrants.values()),
      this.auditLog,
      this.config.webhookSigningSecret
    );

    for (const blocked of syncResult.blockedReferrals) {
      blockedReferrals.push(blocked);
    }

    // Step 6: Persist timed referrals, queue human reviews for crisis/SUD, and enqueue outbox/magic links
    const heldForHumanReviewTaskIds: string[] = [];
    const issuedMagicLinks: CoordinatedIntakeOutcome["issuedMagicLinks"] = [];

    const needByReferralId = new Map(
      authorizedNeeds.map((n) => [
        `${request.familyFirstPacket.packetId}-${n.needId}`,
        n,
      ])
    );

    for (const ref of syncResult.dispatchedReferrals) {
      const originatingNeed = needByReferralId.get(ref.referralId);
      const urgency = originatingNeed?.urgency ?? "ROUTINE";

      const timedRecord: TimedReferralRecord = {
        ...ref,
        createdAt: nowIso,
        urgency,
      };
      this.referrals.set(ref.referralId, timedRecord);

      // Route urgent crises or 42 CFR Part 2 SUD disclosures to Human Review Queue
      if (urgency === "URGENT" || ref.sensitivityLevel === "SENSITIVE_SUD") {
        const taskId = `rev-${ref.referralId}`;
        this.reviewQueue.openReviewTask({
          taskId,
          referralId: ref.referralId,
          residentRef: ref.residentRef,
          targetAgencyId: ref.targetAgencyId,
          serviceCategory: ref.serviceCategory,
          sensitivityLevel: ref.sensitivityLevel,
          triggerReason:
            ref.sensitivityLevel === "SENSITIVE_SUD"
              ? "SENSITIVE_SUD_DISCLOSURE"
              : "CRISIS_URGENCY_ESCALATION",
          summaryNote: `Automated hold on ${ref.serviceCategory} referral (${urgency}, ${ref.sensitivityLevel}) prior to external partner release.`,
          openedByActorId: request.actorId,
          nowIso,
        });
        heldForHumanReviewTaskIds.push(taskId);
        continue;
      }

      const agency = this.agencyRegistry.getAgency(ref.targetAgencyId);
      if (agency?.integrationChannel === "WEBHOOK_JSON" && agency.webhookEndpointUrl) {
        this.outboxDispatcher.enqueue({
          outboxId: `obx-${ref.referralId}`,
          referralId: ref.referralId,
          targetAgencyId: ref.targetAgencyId,
          destinationUrl: agency.webhookEndpointUrl,
          payload: {
            referralId: ref.referralId,
            residentPseudonymRef: ref.residentRef,
            serviceCategory: ref.serviceCategory,
            urgency,
            jurisdictionCounty: scrubbedEnvelope.jurisdictionCounty,
            ageBracket: scrubbedEnvelope.ageBracket,
            householdSize: scrubbedEnvelope.householdSize,
            redactedNarrativeSummary: scrubbedEnvelope.redactedNarrativeSummary,
          },
          nowIso,
        });
      } else if (agency?.integrationChannel === "MAGIC_LINK_PORTAL") {
        const link = this.magicLinkService.issueActionLink({
          referral: ref,
          allowedActions: ["ACCEPTED", "DECLINED"],
          issuedByActorId: request.actorId,
          nowEpochSec,
        });
        issuedMagicLinks.push({
          referralId: ref.referralId,
          targetAgencyId: ref.targetAgencyId,
          responderUrl: link.responderUrl,
          expiresAtIso: link.expiresAtIso,
        });
      }
    }

    return {
      scrubbedEnvelope,
      fssaPreScreen,
      dispatchedReferrals: syncResult.dispatchedReferrals,
      heldForHumanReviewTaskIds,
      blockedReferrals,
      issuedMagicLinks,
    };
  }

  public advanceReferralState(params: {
    referralId: string;
    nextState: ReferralState;
    actorId: string;
    outcomeNotes?: string;
    nowIso?: string;
  }): TimedReferralRecord {
    const existing = this.referrals.get(params.referralId);
    if (!existing) {
      throw new Error(`Referral ${params.referralId} not found.`);
    }

    const nowIso = params.nowIso ?? new Date().toISOString();
    const updatedBase = transitionReferral(
      existing,
      params.nextState,
      nowIso,
      params.outcomeNotes
    );

    const updatedTimed: TimedReferralRecord = {
      ...existing,
      ...updatedBase,
      acknowledgedAt:
        existing.acknowledgedAt ??
        (params.nextState === "ACCEPTED" || params.nextState === "DECLINED"
          ? nowIso
          : undefined),
      resolvedAt:
        params.nextState === "OUTCOME_VERIFIED" ||
        params.nextState === "CLOSED_UNRESOLVED"
          ? nowIso
          : existing.resolvedAt,
    };

    this.referrals.set(params.referralId, updatedTimed);
    this.auditLog.append(
      params.actorId,
      `REFERRAL_TRANSITION_${params.nextState}`,
      params.referralId,
      nowIso
    );

    return { ...updatedTimed };
  }

  public generateWellbeingReport(nowIso?: string): IndianaWellbeingReport {
    return evaluateIndianaWellbeingMetrics(
      Array.from(this.referrals.values()),
      nowIso
    );
  }

  public runOversightAudit(
    actorId: string,
    nowIso?: string
  ): CivilRightsOversightReport {
    const snapshots = Array.from(this.referrals.values()).map((r) => ({
      referralId: r.referralId,
      residentRef: r.residentRef,
      targetAgencyId: r.targetAgencyId,
      serviceCategory: r.serviceCategory,
      sensitivityLevel: r.sensitivityLevel,
      state: r.state,
      createdAtIso: r.createdAt,
      updatedAtIso: r.updatedAt,
    }));

    return runCivilRightsAndEquityOversight({
      referrals: snapshots,
      consentGrants: Array.from(this.consentGrants.values()),
      auditLog: this.auditLog,
      actorId,
      nowIso,
    });
  }
}
