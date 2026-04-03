export interface FirewallRule {
  id: string;
  name: string;
  ruleType: 'ALLOW' | 'BLOCK' | 'RATE_LIMIT';
  protocol: 'TCP' | 'UDP' | 'ICMP' | 'ALL';
  sourceIp: string;
  sourcePort?: number;
  destinationIp: string;
  destinationPort?: number;
  action: 'ACCEPT' | 'DROP' | 'REJECT' | 'LOG';
  direction: 'INBOUND' | 'OUTBOUND' | 'BOTH';
  priority: number;
  enabled: boolean;
  createdAt: Date;
  updatedAt: Date;
  description?: string;
  rateLimit?: {
    requestsPerMinute: number;
    burstSize: number;
  };
}

export interface TrafficLog {
  id: string;
  timestamp: Date;
  sourceIp: string;
  destinationIp: string;
  protocol: string;
  sourcePort: number;
  destinationPort: number;
  action: string;
  ruleId?: string;
  bytes: number;
  packetCount: number;
  country?: string;
  city?: string;
  isThreat: boolean;
  threatType?: string;
}

export interface FirewallStats {
  totalRules: number;
  activeRules: number;
  blockedToday: number;
  allowedToday: number;
  threatsDetected: number;
  topSourceIps: Array<{ ip: string; count: number }>;
  topDestinations: Array<{ ip: string; count: number }>;
}