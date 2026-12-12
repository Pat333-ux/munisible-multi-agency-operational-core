import http, { IncomingMessage, ServerResponse } from "node:http";
import { createHmac, timingSafeEqual } from "node:crypto";
import { TamperEvidentAuditLog } from "./audit/auditLog";
import { processIntakeReferral } from "./intake/intakeService";
import { transitionReferral } from "./referrals/referralEngine";
import { ConsentGrant, ReferralRecord, ReferralState } from "./types/domain";

const PORT = Number(process.env.PORT || 8080);
const WEBHOOK_SECRET = process.env.MUNISIBLE_WEBHOOK_SECRET || "dev-local-secret-change-in-prod";

const auditLog = new TamperEvidentAuditLog();
const consentStore = new Map<string, ConsentGrant>();
const referralStore = new Map<string, ReferralRecord>();

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  const payload = JSON.stringify(body, null, 2);
  res.writeHead(statusCode, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

function verifyHmacSignature(rawBody: string, signatureHeader: string | undefined): boolean {
  if (!signatureHeader) return false;
  const expected = createHmac("sha256", WEBHOOK_SECRET).update(rawBody).digest("hex");
  const expectedBuf = Buffer.from(expected, "utf8");
  const providedBuf = Buffer.from(signatureHeader.replace(/^sha256=/, ""), "utf8");
  if (expectedBuf.length !== providedBuf.length) return false;
  return timingSafeEqual(expectedBuf, providedBuf);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  const method = req.method || "GET";

  try {
    // 1. Health & Audit Integrity Check
    if (method === "GET" && url.pathname === "/health") {
      return sendJson(res, 200, {
        status: "ok",
        auditChainIntact: auditLog.verifyChain(),
        totalAuditEntries: auditLog.getEntries().length,
        activeReferrals: referralStore.size,
      });
    }

    // 2. Register Resident Consent Grant (42 CFR Part 2 / Purpose-Bound)
    if (method === "POST" && url.pathname === "/v1/consents") {
      const rawBody = await readBody(req);
      const grant = JSON.parse(rawBody) as ConsentGrant;
      consentStore.set(grant.grantId, grant);
      auditLog.append(grant.residentRef, "CONSENT_GRANTED", grant.grantId);
      return sendJson(res, 201, { registered: true, grant });
    }

    // 3. Submit Intake Referral (Enforces Consent Guard + Audit Trail)
    if (method === "POST" && url.pathname === "/v1/referrals") {
      const rawBody = await readBody(req);
      const payload = JSON.parse(rawBody) as {
        referralId: string;
        residentRef: string;
        targetAgencyId: string;
        serviceCategory: string;
        sensitivityLevel: "STANDARD" | "PROTECTED_HEALTH" | "SENSITIVE_SUD";
        purpose: string;
        actorId: string;
      };

      const result = processIntakeReferral(
        {
          ...payload,
          grants: Array.from(consentStore.values()),
        },
        auditLog
      );

      referralStore.set(result.referral.referralId, result.referral);
      return sendJson(res, result.consentAllowed ? 201 : 403, result);
    }

    // 4. Agency Referral State Transition (Requires HMAC-SHA256 Signature)
    const transitionMatch = url.pathname.match(/^\/v1\/referrals\/([^/]+)\/transition$/);
    if (method === "POST" && transitionMatch) {
      const rawBody = await readBody(req);
      const signature = req.headers["x-munisible-signature"] as string | undefined;

      if (!verifyHmacSignature(rawBody, signature)) {
        auditLog.append("UNAUTHENTICATED_CALLER", "HMAC_VERIFICATION_FAILED", transitionMatch[1]);
        return sendJson(res, 401, { error: "Invalid or missing x-munisible-signature header" });
      }

      const referralId = decodeURIComponent(transitionMatch[1]);
      const existing = referralStore.get(referralId);
      if (!existing) {
        return sendJson(res, 404, { error: `Referral ${referralId} not found` });
      }

      const { nextState, actorId, outcomeNotes } = JSON.parse(rawBody) as {
        nextState: ReferralState;
        actorId: string;
        outcomeNotes?: string;
      };

      const updated = transitionReferral(existing, nextState, new Date().toISOString(), outcomeNotes);
      referralStore.set(referralId, updated);
      auditLog.append(actorId, `REFERRAL_${nextState}`, referralId);

      return sendJson(res, 200, { referral: updated });
    }

    // 5. Inspect Append-Only Audit Ledger
    if (method === "GET" && url.pathname === "/v1/audit") {
      return sendJson(res, 200, {
        chainVerified: auditLog.verifyChain(),
        entries: auditLog.getEntries(),
      });
    }

    return sendJson(res, 404, { error: "Route not found" });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unexpected server error";
    return sendJson(res, 400, { error: message });
  }
});

server.listen(PORT, () => {
  console.log(`Munisible Multi-Agency Operational Core listening on port ${PORT}`);
});
