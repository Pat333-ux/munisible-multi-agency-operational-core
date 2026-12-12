import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  MunisibleOperationalCoordinator,
  PlatformCoordinatorConfig,
} from "../src/orchestrator/platformCoordinator";
import { deriveResidentPseudonym } from "../src/privacy/piiScrubber";
import { computeCanonicalIntakeDigest } from "../src/security/eip712Verifier";

describe("MunisibleOperationalCoordinator end-to-end workflow", () => {
  const PII_SALT = "test-vigo-county-pii-salt-2026";
  const WEBHOOK_SECRET = "test-webhook-signing-secret-2026";
  const MAGIC_SECRET = "test-magic-link-secret-2026";

  function buildCoordinator(deliveredPayloads: Array<{ url: string; body: string }>) {
    const config: PlatformCoordinatorConfig = {
      webhookSigningSecret: WEBHOOK_SECRET,
      piiHmacSaltSecret: PII_SALT,
      magicLinkPortalBaseUrl: "https://portal.munisible.local/agency",
      magicLinkSigningSecret: MAGIC_SECRET,
      recoverEip712Signer: (_digestHex, signatureHex) => {
        // Test recovery stub: expects signatureHex formatted as "sig:<signerAddress>"
        if (!signatureHex.startsWith("sig:")) {
          throw new Error("Invalid test signature format");
        }
        return signatureHex.slice(4);
      },
      webhookTransport: async (url, _headers, body) => {
        deliveredPayloads.push({ url, body });
        return { ok: true, statusCode: 200 };
      },
    };

    return new MunisibleOperationalCoordinator(config);
  }

  it("coordinates intake, PII scrubbing, FSSA screening, consent isolation, human review holds, outbox dispatch, magic links, and outcome reporting", async () => {
    const deliveredWebhooks: Array<{ url: string; body: string }> = [];
    const coordinator = buildCoordinator(deliveredWebhooks);

    const nowIso = "2026-12-12T14:00:00.000Z";
    const nowEpochSec = Math.floor(Date.parse(nowIso) / 1000);

    // 1. Register partner agencies with varying channels, sensitivity tiers, and onboarding status
    coordinator.registerAgency(
      {
        agencyId: "thrive-west-central",
        legalName: "Thrive West Central",
        jurisdiction: "Vigo County, IN",
        participationStatus: "ACTIVE",
        mouExecutedAtIso: "2026-11-01T00:00:00.000Z",
        dsaExecutedAtIso: "2026-11-01T00:00:00.000Z",
        supportedCategories: ["HOUSING", "BENEFITS_FSSA"],
        maxAuthorizedSensitivity: "STANDARD",
        integrationChannel: "WEBHOOK_JSON",
        webhookEndpointUrl: "https://partners.example.org/thrive/referrals",
        primaryContactRole: "Regional Housing Intake Lead",
        updatedAtIso: nowIso,
      },
      "admin-tarwater"
    );

    coordinator.registerAgency(
      {
        agencyId: "united-way-wabash-valley",
        legalName: "United Way of the Wabash Valley",
        jurisdiction: "Wabash Valley, IN",
        participationStatus: "ACTIVE",
        mouExecutedAtIso: "2026-11-05T00:00:00.000Z",
        dsaExecutedAtIso: "2026-11-05T00:00:00.000Z",
        supportedCategories: ["FOOD_SECURITY"],
        maxAuthorizedSensitivity: "STANDARD",
        integrationChannel: "MAGIC_LINK_PORTAL",
        primaryContactRole: "Community Resource Navigator",
        updatedAtIso: nowIso,
      },
      "admin-tarwater"
    );

    coordinator.registerAgency(
      {
        agencyId: "hamilton-center",
        legalName: "Hamilton Center, Inc.",
        jurisdiction: "Terre Haute, IN",
        participationStatus: "ACTIVE",
        mouExecutedAtIso: "2026-11-10T00:00:00.000Z",
        dsaExecutedAtIso: "2026-11-10T00:00:00.000Z",
        supportedCategories: ["BEHAVIORAL_HEALTH"],
        maxAuthorizedSensitivity: "SENSITIVE_SUD",
        integrationChannel: "WEBHOOK_JSON",
        webhookEndpointUrl: "https://partners.example.org/hamilton/referrals",
        primaryContactRole: "Clinical Intake Coordinator",
        updatedAtIso: nowIso,
      },
      "admin-tarwater"
    );

    // Prospective agency without signed MOU/DSA
    coordinator.registerAgency(
      {
        agencyId: "prospective-childcare-net",
        legalName: "Wabash Early Learning Network",
        jurisdiction: "Vigo County, IN",
        participationStatus: "MOU_PENDING",
        supportedCategories: ["CHILDCARE"],
        maxAuthorizedSensitivity: "STANDARD",
        integrationChannel: "MANUAL_COORDINATOR_HANDOFF",
        primaryContactRole: "Program Director",
        updatedAtIso: nowIso,
      },
      "admin-tarwater"
    );

    // 2. Derive resident pseudonym and record granular consent grants
    const residentRef = deriveResidentPseudonym(
      "Jordan Vance",
      "1988-04-19",
      PII_SALT
    );

    coordinator.registerConsentGrant(
      {
        grantId: "grant-housing-1",
        residentRef,
        agencyId: "thrive-west-central",
        purpose: "HOUSING_STABILIZATION",
        sensitivityLevel: "STANDARD",
        grantedAt: "2026-12-12T13:50:00.000Z",
        expiresAt: "2027-03-12T13:50:00.000Z",
      },
      "field-agent-01",
      nowIso
    );

    coordinator.registerConsentGrant(
      {
        grantId: "grant-food-1",
        residentRef,
        agencyId: "united-way-wabash-valley",
        purpose: "FOOD_PANTRY_SUPPORT",
        sensitivityLevel: "STANDARD",
        grantedAt: "2026-12-12T13:50:00.000Z",
        expiresAt: "2027-03-12T13:50:00.000Z",
      },
      "field-agent-01",
      nowIso
    );

    coordinator.registerConsentGrant(
      {
        grantId: "grant-sud-1",
        residentRef,
        agencyId: "hamilton-center",
        purpose: "SUD_RECOVERY_INTAKE",
        sensitivityLevel: "SENSITIVE_SUD",
        grantedAt: "2026-12-12T13:50:00.000Z",
        expiresAt: "2027-01-12T13:50:00.000Z",
      },
      "field-agent-01",
      nowIso
    );

    // 3. Prepare EIP-712 signed intake attestation
    const signerAddress = "0x71c7656ec7ab88b098defb751b7401b5f6d8976f";
    const unsignedSubmission = {
      submissionId: "sub-2026-001",
      residentRef,
      signerAddress,
      nonce: 1,
      deadlineEpochSec: nowEpochSec + 3600,
      requestedCategories: ["HOUSING", "FOOD_SECURITY", "BEHAVIORAL_HEALTH", "CHILDCARE"],
      consentScopeHash: "0xabc123scope",
      payloadDigestHex: "0xdef456payload",
    };

    // Ensure canonical digest computation is deterministic
    const digest = computeCanonicalIntakeDigest(
      {
        name: "MunisibleMunicipalWellbeingIntake",
        version: "1",
        chainId: 11155111,
        verifyingContract: "0x0000000000000000000000000000000000000000",
      },
      unsignedSubmission
    );
    assert.equal(digest.length, 64);

    // 4. Execute end-to-end coordinated intake
    const outcome = coordinator.executeCoordinatedIntake({
      rawResident: {
        residentLegalName: "Jordan Vance",
        dateOfBirthIso: "1988-04-19",
        streetAddress: "742 Wabash Ave",
        city: "Terre Haute",
        county: "Vigo",
        stateCode: "IN",
        zipCode: "47807",
        phoneNumber: "812-555-0199",
        householdSize: 3,
        narrativeNotes:
          "Jordan Vance at 742 Wabash Ave needs rental arrears help and food support; call 812-555-0199.",
      },
      signedAttestation: {
        ...unsignedSubmission,
        signatureHex: `sig:${signerAddress}`,
      },
      householdProfile: {
        householdSize: 3,
        grossMonthlyIncomeUsd: 2100,
        hasElderlyOrDisabledMember: false,
        hasDependentChildrenUnder18: true,
        facingUtilityShutoffOrHousingCrisis: true,
        indianaResidentConfirmed: true,
      },
      familyFirstPacket: {
        packetId: "pkt-ff-900",
        curriculumWeek: 1,
        coordinatorActorId: "field-agent-01",
        issuedAtIso: nowIso,
        needs: [
          {
            needId: "n1",
            category: "HOUSING",
            urgency: "ROUTINE",
            purposeCode: "HOUSING_STABILIZATION",
            sensitivityLevel: "STANDARD",
            recommendedAgencyId: "thrive-west-central",
          },
          {
            needId: "n2",
            category: "FOOD_SECURITY",
            urgency: "ROUTINE",
            purposeCode: "FOOD_PANTRY_SUPPORT",
            sensitivityLevel: "STANDARD",
            recommendedAgencyId: "united-way-wabash-valley",
          },
          {
            needId: "n3",
            category: "BEHAVIORAL_HEALTH",
            urgency: "PRIORITY",
            purposeCode: "SUD_RECOVERY_INTAKE",
            sensitivityLevel: "SENSITIVE_SUD",
            recommendedAgencyId: "hamilton-center",
          },
          {
            needId: "n4",
            category: "CHILDCARE",
            urgency: "ROUTINE",
            purposeCode: "CHILDCARE_VOUCHER",
            sensitivityLevel: "STANDARD",
            recommendedAgencyId: "prospective-childcare-net",
          },
        ],
      },
      actorId: "field-agent-01",
      nowIso,
    });

    // Verify PII scrubbing removed name, phone, and street address
    assert.equal(outcome.scrubbedEnvelope.residentPseudonymRef, residentRef);
    assert.equal(outcome.scrubbedEnvelope.zipPrefixThree, "478");
    assert.equal(outcome.scrubbedEnvelope.redactedNarrativeSummary.includes("Jordan"), false);
    assert.equal(outcome.scrubbedEnvelope.redactedNarrativeSummary.includes("812-555-0199"), false);
    assert.equal(outcome.scrubbedEnvelope.redactedNarrativeSummary.includes("742 Wabash Ave"), false);

    // Verify FSSA advisory pre-screen evaluated programs
    assert.ok(outcome.fssaPreScreen);
    const snapResult = outcome.fssaPreScreen.programOutcomes.find(
      (p) => p.programCode === "INDIANA_SNAP"
    );
    assert.equal(snapResult?.screenedLikelyEligible, true);

    // Verify prospective agency (MOU_PENDING) was blocked
    assert.equal(outcome.blockedReferrals.length, 1);
    assert.equal(outcome.blockedReferrals[0].targetAgencyId, "prospective-childcare-net");

    // Verify 42 CFR Part 2 SUD referral was held in Human Review Queue
    assert.equal(outcome.heldForHumanReviewTaskIds.length, 1);
    assert.equal(outcome.heldForHumanReviewTaskIds[0], "rev-pkt-ff-900-n3");

    // Verify Magic Link was issued for United Way
    assert.equal(outcome.issuedMagicLinks.length, 1);
    assert.equal(outcome.issuedMagicLinks[0].targetAgencyId, "united-way-wabash-valley");

    // 5. Flush Transactional Outbox for Thrive West Central webhook
    const batch = await coordinator.outboxDispatcher.processDueMessages(nowIso);
    assert.equal(batch.delivered, 1);
    assert.equal(deliveredWebhooks.length, 1);
    assert.equal(deliveredWebhooks[0].url, "https://partners.example.org/thrive/referrals");
    assert.equal(deliveredWebhooks[0].body.includes("Jordan Vance"), false);

    // 6. Progress housing referral to OUTCOME_VERIFIED and evaluate Wellbeing Metrics
    coordinator.advanceReferralState({
      referralId: "pkt-ff-900-n1",
      nextState: "ACCEPTED",
      actorId: "thrive-coordinator",
      nowIso: "2026-12-12T16:00:00.000Z",
    });
    coordinator.advanceReferralState({
      referralId: "pkt-ff-900-n1",
      nextState: "SERVICE_DELIVERED",
      actorId: "thrive-coordinator",
      nowIso: "2026-12-13T10:00:00.000Z",
    });
    coordinator.advanceReferralState({
      referralId: "pkt-ff-900-n1",
      nextState: "OUTCOME_VERIFIED",
      actorId: "thrive-coordinator",
      outcomeNotes: "Rental arrears paid; eviction notice rescinded.",
      nowIso: "2026-12-14T12:00:00.000Z",
    });

    const wellbeingReport = coordinator.generateWellbeingReport("2026-12-14T13:00:00.000Z");
    assert.equal(wellbeingReport.totalReferralsEvaluated, 3);
    assert.equal(wellbeingReport.overallVerifiedResolutionRatePct, 100);
    assert.equal(wellbeingReport.overallSlaCompliancePct, 100);

    // 7. Run Civil Rights & Equity Oversight Audit and verify intact SHA-256 hash chain
    const oversight = coordinator.runOversightAudit("oversight-officer-1", "2026-12-14T13:05:00.000Z");
    assert.equal(oversight.highSeverityCount, 0);
    assert.equal(coordinator.auditLog.verifyChain(), true);
  });
});
