import { createHmac } from "node:crypto";
import { TamperEvidentAuditLog } from "../audit/auditLog";

export type OutboxMessageStatus = "PENDING" | "DELIVERED" | "DEAD_LETTER";

export interface OutboxRecord {
  outboxId: string;
  referralId: string;
  targetAgencyId: string;
  destinationUrl: string;
  payloadJson: string;
  status: OutboxMessageStatus;
  attemptCount: number;
  maxAttempts: number;
  nextAttemptAtIso: string;
  lastError?: string;
  deliveredAtIso?: string;
}

export type WebhookTransport = (
  url: string,
  headers: Record<string, string>,
  body: string
) => Promise<{ ok: boolean; statusCode: number; errorText?: string }>;

export interface OutboxBatchSummary {
  processed: number;
  delivered: number;
  retrying: number;
  deadLettered: number;
}

function computeBackoffMs(attemptCount: number, baseDelayMs: number = 5000): number {
  const cappedExponent = Math.min(attemptCount, 8);
  return baseDelayMs * Math.pow(2, cappedExponent);
}

function signDeliveryPayload(
  timestampIso: string,
  payloadJson: string,
  secret: string
): string {
  const signedMaterial = `${timestampIso}.${payloadJson}`;
  return `sha256=${createHmac("sha256", secret).update(signedMaterial).digest("hex")}`;
}

export class TransactionalOutboxDispatcher {
  private readonly records = new Map<string, OutboxRecord>();

  constructor(
    private readonly signingSecret: string,
    private readonly transport: WebhookTransport,
    private readonly auditLog: TamperEvidentAuditLog,
    private readonly baseBackoffMs: number = 5000
  ) {}

  public enqueue(params: {
    outboxId: string;
    referralId: string;
    targetAgencyId: string;
    destinationUrl: string;
    payload: Record<string, unknown>;
    maxAttempts?: number;
    nowIso?: string;
  }): OutboxRecord {
    const nowIso = params.nowIso ?? new Date().toISOString();
    const record: OutboxRecord = {
      outboxId: params.outboxId,
      referralId: params.referralId,
      targetAgencyId: params.targetAgencyId,
      destinationUrl: params.destinationUrl,
      payloadJson: JSON.stringify(params.payload),
      status: "PENDING",
      attemptCount: 0,
      maxAttempts: params.maxAttempts ?? 5,
      nextAttemptAtIso: nowIso,
    };

    this.records.set(record.outboxId, record);
    this.auditLog.append(
      "OUTBOX_SYSTEM",
      "OUTBOX_EVENT_ENQUEUED",
      record.outboxId,
      nowIso
    );
    return record;
  }

  public async processDueMessages(
    nowIso: string = new Date().toISOString()
  ): Promise<OutboxBatchSummary> {
    const nowMs = Date.parse(nowIso);
    const summary: OutboxBatchSummary = {
      processed: 0,
      delivered: 0,
      retrying: 0,
      deadLettered: 0,
    };

    for (const record of this.records.values()) {
      if (record.status !== "PENDING") continue;
      if (Date.parse(record.nextAttemptAtIso) > nowMs) continue;

      summary.processed += 1;
      record.attemptCount += 1;

      const signature = signDeliveryPayload(
        nowIso,
        record.payloadJson,
        this.signingSecret
      );

      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "X-Munisible-Outbox-Id": record.outboxId,
        "X-Munisible-Timestamp": nowIso,
        "X-Munisible-Signature": signature,
      };

      try {
        const response = await this.transport(
          record.destinationUrl,
          headers,
          record.payloadJson
        );

        if (response.ok) {
          record.status = "DELIVERED";
          record.deliveredAtIso = nowIso;
          record.lastError = undefined;
          summary.delivered += 1;

          this.auditLog.append(
            "OUTBOX_SYSTEM",
            "OUTBOX_EVENT_DELIVERED",
            record.outboxId,
            nowIso
          );
          continue;
        }

        record.lastError = `HTTP ${response.statusCode}: ${response.errorText ?? "Partner endpoint rejected delivery"}`;
      } catch (err) {
        record.lastError =
          err instanceof Error ? err.message : "Network transport failure";
      }

      if (record.attemptCount >= record.maxAttempts) {
        record.status = "DEAD_LETTER";
        summary.deadLettered += 1;
        this.auditLog.append(
          "OUTBOX_SYSTEM",
          "OUTBOX_EVENT_DEAD_LETTERED",
          record.outboxId,
          nowIso
        );
      } else {
        const delayMs = computeBackoffMs(record.attemptCount, this.baseBackoffMs);
        record.nextAttemptAtIso = new Date(nowMs + delayMs).toISOString();
        summary.retrying += 1;
        this.auditLog.append(
          "OUTBOX_SYSTEM",
          "OUTBOX_EVENT_RETRY_SCHEDULED",
          record.outboxId,
          nowIso
        );
      }
    }

    return summary;
  }

  public getRecord(outboxId: string): OutboxRecord | undefined {
    return this.records.get(outboxId);
  }

  public listByStatus(status: OutboxMessageStatus): OutboxRecord[] {
    return Array.from(this.records.values()).filter((r) => r.status === status);
  }
}
