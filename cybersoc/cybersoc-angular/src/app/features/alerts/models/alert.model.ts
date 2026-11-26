export type AlertSeverity = 'Critical' | 'High' | 'Medium' | 'Low';

export type AlertStatus =
  | 'New'
  | 'In Progress'
  | 'Escalated'
  | 'Closed';

export interface SecurityAlert {
  id: string;
  title: string;
  description: string;
  severity: AlertSeverity;
  status: AlertStatus;
  sourceIp: string;
  destinationIp: string;
  source: string;
  assignedTo: string;
  createdAt: Date;
}