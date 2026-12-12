import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { TamperEvidentAuditLog } from "../audit/auditLog";
import { transitionReferral } from "../referrals/referralEngine";
import { ReferralRecord, ReferralState } from "../types/domain";

export interface MagicLinkTokenClaims {
  tokenId: string;
  referralId: string;
  targetAgencyId: string;
  allowedActions: Array<"ACCEPTED" | "DECLINED" | "SERVICE_DELIVERED" | "OUTCOME_VERIFIED">;
  issuedAtEpochSec: number;
  expiresAtEpochSec: number;
}

export interface IssuedMagicLink {
  tokenId: string;
  referralId: string;
  targetAgencyId: string;
  responderUrl: string;
  expiresAtIso: string;
}

export interface MagicLinkActionSubmission {
  tokenString: string;
  selectedAction: "ACCEPTED" | "DECLINED" | "SERVICE_DELIVERED" | "OUTCOME_VERIFIED";
  agencyResponderEmailOrRole: string;
  outcomeNotes?: string;
  nowEpochSec?: number;
}

function base64UrlEncode(input: string): string {
  return Buffer.from(input, "utf8").toString("base64url");
}

function base64UrlDecode(input: string): string {
  return Buffer.from(input, "base64url").toString("utf8");
}

function signTokenPayload(encodedClaims: string, secret: string): string {
  return createHmac("sha256", secret).update(encodedClaims).digest("base64url");
}

export class MagicLinkAgencyResponderService {
  private readonly consumedTokens = new Set<string>();

  constructor(
    private readonly portalBaseUrl: string,
    private readonly tokenSigningSecret: string,
    private readonly auditLog: TamperEvidentAuditLog
  ) {}

  public issueActionLink(params: {
    referral: ReferralRecord;
    allowedActions: Array<"ACCEPTED" | "DECLINED" | "SERVICE_DELIVERED" | "OUTCOME_VERIFIED">;
    ttlHours?: number;
    issuedByActorId: string;
    nowEpochSec?: number;
  }): IssuedMagicLink {
    const nowSec = params.nowEpochSec ?? Math.floor(Date.now() / 1000);
    const ttlSec = Math.max(1, Math.floor((params.ttlHours ?? 72) * 3600));
    const tokenId = `ml_${randomBytes(12).toString("hex")}`;

    const claims: MagicLinkTokenClaims = {
      tokenId,
      referralId: params.referral.referralId,
      targetAgencyId: params.referral.targetAgencyId,
      allowedActions: params.allowedActions,
      issuedAtEpochSec: nowSec,
      expiresAtEpochSec: nowSec + ttlSec,
    };

    const encodedClaims = base64UrlEncode(JSON.stringify(claims));
    const signature = signTokenPayload(encodedClaims, this.tokenSigningSecret);
    const signedToken = `${encodedClaims}.${signature}`;

    const cleanBase = this.portalBaseUrl.replace(/\/+$/, "");
    const responderUrl = `${cleanBase}/respond?token=${encodeURIComponent(signedToken)}`;

    this.auditLog.append(
      params.issuedByActorId,
      "MAGIC_LINK_ISSUED",
      `${params.referral.referralId}:${tokenId}`,
      new Date(nowSec * 1000).toISOString()
    );

    return {
      tokenId,
      referralId: params.referral.referralId,
      targetAgencyId: params.referral.targetAgencyId,
      responderUrl,
      expiresAtIso: new Date(claims.expiresAtEpochSec * 1000).toISOString(),
    };
  }

  public verifyAndApplyResponse(
    referral: ReferralRecord,
    submission: MagicLinkActionSubmission
  ): ReferralRecord {
    const nowSec = submission.nowEpochSec ?? Math.floor(Date.now() / 1000);
    const nowIso = new Date(nowSec * 1000).toISOString();

    const parts = submission.tokenString.split(".");
    if (parts.length !== 2) {
      throw new Error("Malformed magic-link token format.");
    }

    const [encodedClaims, providedSig] = parts;
    const expectedSig = signTokenPayload(encodedClaims, this.tokenSigningSecret);

    const expectedBuf = Buffer.from(expectedSig, "utf8");
    const providedBuf = Buffer.from(providedSig, "utf8");
    if (
      expectedBuf.length !== providedBuf.length ||
      !timingSafeEqual(expectedBuf, providedBuf)
    ) {
      this.auditLog.append(
        submission.agencyResponderEmailOrRole,
        "MAGIC_LINK_INVALID_SIGNATURE",
        referral.referralId,
        nowIso
      );
      throw new Error("Magic-link signature verification failed.");
    }

    const claims = JSON.parse(base64UrlDecode(encodedClaims)) as MagicLinkTokenClaims;

    if (claims.expiresAtEpochSec <= nowSec) {
      this.auditLog.append(
        submission.agencyResponderEmailOrRole,
        "MAGIC_LINK_EXPIRED",
        claims.tokenId,
        nowIso
      );
      throw new Error("Magic-link token has expired.");
    }

    if (this.consumedTokens.has(claims.tokenId)) {
      this.auditLog.append(
        submission.agencyResponderEmailOrRole,
        "MAGIC_LINK_REPLAY_BLOCKED",
        claims.tokenId,
        nowIso
      );
      throw new Error("Magic-link token has already been used.");
    }

    if (claims.referralId !== referral.referralId) {
      throw new Error("Magic-link token does not match target referral ID.");
    }

    if (!claims.allowedActions.includes(submission.selectedAction)) {
      throw new Error(
        `Action ${submission.selectedAction} is not permitted by this magic-link token.`
      );
    }

    if (!submission.agencyResponderEmailOrRole.trim()) {
      throw new Error("Responder identifier is required to record agency action.");
    }

    const nextState: ReferralState = submission.selectedAction;
    const updatedReferral = transitionReferral(
      referral,
      nextState,
      nowIso,
      submission.outcomeNotes
    );

    this.consumedTokens.add(claims.tokenId);

    this.auditLog.append(
      `${claims.targetAgencyId}:${submission.agencyResponderEmailOrRole.trim()}`,
      `MAGIC_LINK_${nextState}`,
      referral.referralId,
      nowIso
    );

    return updatedReferral;
  }
}
