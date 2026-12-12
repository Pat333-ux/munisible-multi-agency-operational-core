import { createHash } from "node:crypto";
import { TamperEvidentAuditLog } from "../audit/auditLog";

export interface Eip712DomainSeparator {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: string;
}

export interface SignedIntakeSubmission {
  submissionId: string;
  residentRef: string;
  signerAddress: string;
  nonce: number;
  deadlineEpochSec: number;
  requestedCategories: string[];
  consentScopeHash: string;
  payloadDigestHex: string;
  signatureHex: string;
}

export type SignatureRecoveryFn = (
  typedDataDigestHex: string,
  signatureHex: string
) => string;

export interface IntakeVerificationOutcome {
  valid: boolean;
  reason: string;
  typedDataDigestHex: string;
  recoveredAddress?: string;
}

const DEFAULT_DOMAIN: Eip712DomainSeparator = {
  name: "MunisibleMunicipalWellbeingIntake",
  version: "1",
  chainId: 11155111, // Ethereum Sepolia testnet default; override in production config
  verifyingContract: "0x0000000000000000000000000000000000000000",
};

function normalizeHexAddress(address: string): string {
  return address.trim().toLowerCase();
}

export function computeCanonicalIntakeDigest(
  domain: Eip712DomainSeparator,
  submission: Omit<SignedIntakeSubmission, "signatureHex">
): string {
  const canonicalPayload = JSON.stringify({
    domain: {
      name: domain.name,
      version: domain.version,
      chainId: domain.chainId,
      verifyingContract: normalizeHexAddress(domain.verifyingContract),
    },
    message: {
      submissionId: submission.submissionId,
      residentRef: submission.residentRef,
      signerAddress: normalizeHexAddress(submission.signerAddress),
      nonce: submission.nonce,
      deadlineEpochSec: submission.deadlineEpochSec,
      requestedCategories: [...submission.requestedCategories].sort(),
      consentScopeHash: submission.consentScopeHash.toLowerCase(),
      payloadDigestHex: submission.payloadDigestHex.toLowerCase(),
    },
  });

  return createHash("sha256").update(canonicalPayload).digest("hex");
}

export class Eip712IntakeVerifier {
  private readonly usedNonces = new Map<string, Set<number>>();

  constructor(
    private readonly auditLog: TamperEvidentAuditLog,
    private readonly recoverSigner: SignatureRecoveryFn,
    private readonly domain: Eip712DomainSeparator = DEFAULT_DOMAIN
  ) {}

  public verifyAndConsume(
    submission: SignedIntakeSubmission,
    nowEpochSec: number = Math.floor(Date.now() / 1000)
  ): IntakeVerificationOutcome {
    const typedDataDigestHex = computeCanonicalIntakeDigest(this.domain, {
      submissionId: submission.submissionId,
      residentRef: submission.residentRef,
      signerAddress: submission.signerAddress,
      nonce: submission.nonce,
      deadlineEpochSec: submission.deadlineEpochSec,
      requestedCategories: submission.requestedCategories,
      consentScopeHash: submission.consentScopeHash,
      payloadDigestHex: submission.payloadDigestHex,
    });

    const nowIso = new Date(nowEpochSec * 1000).toISOString();
    const expectedSigner = normalizeHexAddress(submission.signerAddress);

    if (submission.deadlineEpochSec <= nowEpochSec) {
      this.auditLog.append(
        expectedSigner,
        "EIP712_SUBMISSION_EXPIRED",
        submission.submissionId,
        nowIso
      );
      return {
        valid: false,
        reason: "Signed intake deadline has expired.",
        typedDataDigestHex,
      };
    }

    const signerNonces = this.usedNonces.get(expectedSigner) ?? new Set<number>();
    if (signerNonces.has(submission.nonce)) {
      this.auditLog.append(
        expectedSigner,
        "EIP712_NONCE_REPLAY_BLOCKED",
        submission.submissionId,
        nowIso
      );
      return {
        valid: false,
        reason: `Nonce ${submission.nonce} has already been consumed for signer ${expectedSigner}.`,
        typedDataDigestHex,
      };
    }

    let recoveredAddress: string;
    try {
      recoveredAddress = normalizeHexAddress(
        this.recoverSigner(typedDataDigestHex, submission.signatureHex)
      );
    } catch (err) {
      this.auditLog.append(
        expectedSigner,
        "EIP712_SIGNATURE_MALFORMED",
        submission.submissionId,
        nowIso
      );
      return {
        valid: false,
        reason:
          err instanceof Error
            ? `Signature recovery failed: ${err.message}`
            : "Signature recovery failed.",
        typedDataDigestHex,
      };
    }

    if (recoveredAddress !== expectedSigner) {
      this.auditLog.append(
        expectedSigner,
        "EIP712_SIGNER_MISMATCH",
        submission.submissionId,
        nowIso
      );
      return {
        valid: false,
        reason: `Recovered signer ${recoveredAddress} does not match claimed signer ${expectedSigner}.`,
        typedDataDigestHex,
        recoveredAddress,
      };
    }

    signerNonces.add(submission.nonce);
    this.usedNonces.set(expectedSigner, signerNonces);

    this.auditLog.append(
      recoveredAddress,
      "EIP712_SUBMISSION_VERIFIED",
      submission.submissionId,
      nowIso
    );

    return {
      valid: true,
      reason: "Typed-data intake signature verified and nonce consumed.",
      typedDataDigestHex,
      recoveredAddress,
    };
  }
}
