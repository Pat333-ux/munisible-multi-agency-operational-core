import { TamperEvidentAuditLog } from "../audit/auditLog";
import { SensitivityLevel } from "../types/domain";

export type ReviewTriggerReason =
  | "CRISIS_URGENCY_ESCALATION"
  | "SENSITIVE_SUD_DISCLOSURE"
  | "OUTBOX_DEAD_LETTER_FALLBACK"
  | "AGENCY_DECLINED_REASSIGNMENT"
  | "RESIDENT_APPEAL_OR_COMPLAINT";

export type ReviewTaskStatus = "OPEN" | "APPROVED" | "REJECTED" | "ESCALATED";

export interface HumanReviewTask {
  taskId: string;
  referralId: string;
  residentRef: string;
  targetAgencyId: string;
  serviceCategory: string;
  sensitivityLevel: SensitivityLevel;
  triggerReason: ReviewTriggerReason;
  summaryNote: string;
  status: ReviewTaskStatus;
  createdAtIso: string;
  assignedReviewerId?: string;
  resolvedAtIso?: string;
  resolutionDecisionNote?: string;
}

export class HumanReviewQueueService {
  private readonly tasks = new Map<string, HumanReviewTask>();

  constructor(private readonly auditLog: TamperEvidentAuditLog) {}

  public openReviewTask(params: {
    taskId: string;
    referralId: string;
    residentRef: string;
    targetAgencyId: string;
    serviceCategory: string;
    sensitivityLevel: SensitivityLevel;
    triggerReason: ReviewTriggerReason;
    summaryNote: string;
    openedByActorId: string;
    nowIso?: string;
  }): HumanReviewTask {
    if (this.tasks.has(params.taskId)) {
      throw new Error(`Human review task ${params.taskId} already exists.`);
    }

    const nowIso = params.nowIso ?? new Date().toISOString();
    const task: HumanReviewTask = {
      taskId: params.taskId,
      referralId: params.referralId,
      residentRef: params.residentRef,
      targetAgencyId: params.targetAgencyId,
      serviceCategory: params.serviceCategory,
      sensitivityLevel: params.sensitivityLevel,
      triggerReason: params.triggerReason,
      summaryNote: params.summaryNote,
      status: "OPEN",
      createdAtIso: nowIso,
    };

    this.tasks.set(task.taskId, task);
    this.auditLog.append(
      params.openedByActorId,
      `HUMAN_REVIEW_OPENED_${params.triggerReason}`,
      task.taskId,
      nowIso
    );

    return { ...task };
  }

  public assignReviewer(
    taskId: string,
    reviewerId: string,
    assignedByActorId: string,
    nowIso: string = new Date().toISOString()
  ): HumanReviewTask {
    const task = this.tasks.get(taskId);
    if (!task) {
      throw new Error(`Human review task ${taskId} not found.`);
    }
    if (task.status !== "OPEN") {
      throw new Error(
        `Cannot assign reviewer to task ${taskId} in status ${task.status}.`
      );
    }

    task.assignedReviewerId = reviewerId;
    this.auditLog.append(
      assignedByActorId,
      "HUMAN_REVIEW_ASSIGNED",
      taskId,
      nowIso
    );

    return { ...task };
  }

  public resolveReviewTask(params: {
    taskId: string;
    reviewerId: string;
    decision: "APPROVED" | "REJECTED" | "ESCALATED";
    resolutionDecisionNote: string;
    nowIso?: string;
  }): HumanReviewTask {
    const task = this.tasks.get(params.taskId);
    if (!task) {
      throw new Error(`Human review task ${params.taskId} not found.`);
    }
    if (task.status !== "OPEN") {
      throw new Error(
        `Human review task ${params.taskId} is already closed with status ${task.status}.`
      );
    }
    if (!params.resolutionDecisionNote.trim()) {
      throw new Error(
        "A documented resolutionDecisionNote is required before closing a human review task."
      );
    }

    const nowIso = params.nowIso ?? new Date().toISOString();
    task.assignedReviewerId = params.reviewerId;
    task.status = params.decision;
    task.resolvedAtIso = nowIso;
    task.resolutionDecisionNote = params.resolutionDecisionNote.trim();

    this.auditLog.append(
      params.reviewerId,
      `HUMAN_REVIEW_${params.decision}`,
      task.taskId,
      nowIso
    );

    return { ...task };
  }

  public listOpenTasks(triggerFilter?: ReviewTriggerReason): HumanReviewTask[] {
    return Array.from(this.tasks.values())
      .filter((t) => t.status === "OPEN")
      .filter((t) => !triggerFilter || t.triggerReason === triggerFilter)
      .map((t) => ({ ...t }))
      .sort((a, b) => a.createdAtIso.localeCompare(b.createdAtIso));
  }

  public getTask(taskId: string): HumanReviewTask | undefined {
    const found = this.tasks.get(taskId);
    return found ? { ...found } : undefined;
  }
}
