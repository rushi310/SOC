import { SecurityAlert } from '../models/alert.model';

export const MOCK_ALERTS: SecurityAlert[] = [
  {
    id: 'ALT-1001',
    title: 'Multiple failed login attempts detected',
    description: 'Repeated authentication failures detected.',
    severity: 'Critical',
    status: 'New',
    sourceIp: '192.168.1.105',
    destinationIp: '10.0.0.15',
    source: 'SIEM',
    assignedTo: 'Unassigned',
    createdAt: new Date()
  },
  {
    id: 'ALT-1002',
    title: 'Suspicious PowerShell execution',
    description: 'Unusual PowerShell activity detected.',
    severity: 'High',
    status: 'In Progress',
    sourceIp: '192.168.1.120',
    destinationIp: '10.0.0.20',
    source: 'EDR',
    assignedTo: 'John Smith',
    createdAt: new Date()
  },
  {
    id: 'ALT-1003',
    title: 'Unusual outbound network traffic',
    description: 'Unexpected outbound network communication.',
    severity: 'Medium',
    status: 'New',
    sourceIp: '192.168.1.130',
    destinationIp: '10.0.0.30',
    source: 'Network IDS',
    assignedTo: 'Unassigned',
    createdAt: new Date()
  },
  {
    id: 'ALT-1004',
    title: 'Endpoint security scan completed',
    description: 'Routine endpoint security scan completed.',
    severity: 'Low',
    status: 'Closed',
    sourceIp: '192.168.1.140',
    destinationIp: '10.0.0.40',
    source: 'EDR',
    assignedTo: 'Sarah',
    createdAt: new Date()
  }
];