import { SeverityLevel } from '../../../shared/telemetry/telemetry.models';

/** Mirrors com.cybersoc.playbook.PlaybookDtos and PlaybookDefinition on the backend. */

export type PlaybookStatus = 'DRAFT' | 'ACTIVE' | 'DISABLED';
export type TriggerType = 'MANUAL' | 'ALERT';
export type StepType = 'ACTION' | 'APPROVAL' | 'NOTIFY';
export type OnFailure = 'STOP' | 'CONTINUE';
export const RUN_STATUSES = ['RUNNING', 'WAITING_APPROVAL', 'RETRY_WAIT', 'SUCCEEDED', 'FAILED', 'REJECTED', 'CANCELLED'] as const;
export type RunStatus = typeof RUN_STATUSES[number];
export type StepStatus = 'PENDING' | 'WAITING_APPROVAL' | 'RETRY_WAIT' | 'SUCCEEDED' | 'FAILED' | 'SKIPPED' | 'REJECTED' | 'CANCELLED';

export interface Step {
  key: string | null;
  name: string;
  type: StepType;
  integrationId: string | null;
  action: string | null;
  params: Record<string, string> | null;
  maxAttempts: number | null;
  backoffSeconds: number | null;
  onFailure: OnFailure | null;
  channel: string | null;
  message: string | null;
  instructions: string | null;
}

export interface Conditions {
  minSeverity: SeverityLevel | null;
  sources: string[];
  titleContains: string | null;
}

export interface PlaybookSummary {
  id: string;
  reference: string;
  name: string;
  status: PlaybookStatus;
  triggerType: TriggerType;
  stepCount: number;
  runsLast7Days: number;
  lastRunAt: string | null;
  lastRunStatus: RunStatus | null;
  updatedAt: string;
}

export interface PlaybookDetail {
  summary: PlaybookSummary;
  description: string | null;
  conditions: Conditions | null;
  steps: { step: Step; integrationName: string | null }[];
  maxRunsPerHour: number;
  createdByName: string | null;
  createdAt: string;
  version: number;
  capabilities: { manage: boolean; run: boolean };
}

export interface PlaybookRequest {
  name: string;
  description: string | null;
  triggerType: TriggerType;
  conditions: Conditions;
  steps: Step[];
  maxRunsPerHour: number;
}

export interface RunSummary {
  id: string;
  reference: string;
  playbookId: string;
  playbookName: string;
  triggerType: TriggerType;
  status: RunStatus;
  alertId: string | null;
  alertReference: string | null;
  startedByName: string | null;
  startedAt: string;
  finishedAt: string | null;
  error: string | null;
  currentStep: string | null;
}

export interface Attempt {
  attemptNo: number;
  success: boolean;
  retryable: boolean;
  message: string;
  simulated: boolean;
  startedAt: string;
  finishedAt: string;
}

export interface RunStep {
  id: string;
  index: number;
  key: string;
  name: string;
  type: StepType;
  status: StepStatus;
  attempts: number;
  maxAttempts: number;
  nextAttemptAt: string | null;
  output: Record<string, unknown> | null;
  error: string | null;
  decidedByName: string | null;
  decisionNote: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  definition: Step;
  history: Attempt[];
}

export interface RunDetail {
  summary: RunSummary;
  context: Record<string, string>;
  steps: RunStep[];
  capabilities: { run: boolean; approve: boolean };
}

/** Variables step parameters and messages can use (in addition to {{input.<name>}}). */
export const ALERT_VARIABLES = ['alert.reference', 'alert.title', 'alert.severity', 'alert.source', 'alert.sourceIp',
  'alert.destinationIp'];

export const FINISHED: RunStatus[] = ['SUCCEEDED', 'FAILED', 'REJECTED', 'CANCELLED'];

/** "user = corp\x" lines → inputs; the server validates names. */
export function parseInputs(text: string): Record<string, string> {
  const inputs: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const eq = line.indexOf('=');
    if (eq > 0) {
      const key = line.slice(0, eq).trim();
      const value = line.slice(eq + 1).trim();
      if (key && value) {
        inputs[key] = value;
      }
    }
  }
  return inputs;
}

/** {{input.x}} names a playbook's steps use, so the run form can ask for them. */
export function inputNames(steps: Step[]): string[] {
  const names = new Set<string>();
  const pattern = /\{\{\s*input\.([a-zA-Z][a-zA-Z0-9_]*)\s*}}/g;
  for (const s of steps) {
    for (const text of [...Object.values(s.params ?? {}), s.message ?? '', s.instructions ?? '']) {
      for (const m of text.matchAll(pattern)) {
        names.add(m[1]);
      }
    }
  }
  return Array.from(names);
}

export function emptyStep(type: StepType): Step {
  return {
    key: null, name: type === 'APPROVAL' ? 'Approve' : type === 'NOTIFY' ? 'Notify the SOC' : '', type,
    integrationId: null, action: null, params: {}, maxAttempts: type === 'ACTION' ? 3 : null,
    backoffSeconds: type === 'ACTION' ? 30 : null, onFailure: 'STOP', channel: type === 'NOTIFY' ? 'SOC_CHANNEL' : null,
    message: null, instructions: null
  };
}
