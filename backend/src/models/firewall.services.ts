import { FirewallRule, TrafficLog } from '../types/firewall';
import { FirewallRule as FirewallRuleModel } from '../models/FirewallRule';
import { TrafficLog as TrafficLogModel } from '../models/TrafficLog';
import geoip from 'geoip-lite';
import { createClient } from 'redis';
import config from '../config';

class FirewallService {
  private rules: Map<string, FirewallRule> = new Map();
  private redisClient;
  private threatIps: Set<string> = new Set();

  constructor() {
    this.redisClient = createClient({ url: config.redisUrl });
    this.redisClient.connect();
  }

  async initialize() {
    await this.loadRulesFromDatabase();
    await this.loadThreatIntelligence();
    console.log('Firewall service initialized');
  }

  async loadRulesFromDatabase() {
    const dbRules = await FirewallRuleModel.find({ enabled: true });
    this.rules.clear();
    
    dbRules.forEach(rule => {
      this.rules.set(rule._id.toString(), rule.toObject());
    });
    
    console.log(`Loaded ${this.rules.size} rules from database`);
  }

  async evaluatePacket(packet: any): Promise<{ action: string; ruleId?: string }> {
    // Check threat IPs first
    if (this.threatIps.has(packet.sourceIp)) {
      await this.logTraffic(packet, 'DROP', 'threat-intel');
      return { action: 'DROP', ruleId: 'threat-intel' };
    }

    // Check rate limiting
    if (await this.isRateLimited(packet.sourceIp)) {
      await this.logTraffic(packet, 'DROP', 'rate-limit');
      return { action: 'DROP', ruleId: 'rate-limit' };
    }

    // Evaluate against rules
    const sortedRules = Array.from(this.rules.values())
      .sort((a, b) => a.priority - b.priority);

    for (const rule of sortedRules) {
      if (this.matchesRule(rule, packet)) {
        await this.logTraffic(packet, rule.action, rule.id);
        
        // Check for threats in this packet
        await this.detectThreats(packet);
        
        return { action: rule.action, ruleId: rule.id };
      }
    }

    // Default action (configurable)
    const defaultAction = 'DROP';
    await this.logTraffic(packet, defaultAction);
    return { action: defaultAction };
  }

  private matchesRule(rule: FirewallRule, packet: any): boolean {
    // Protocol check
    if (rule.protocol !== 'ALL' && rule.protocol !== packet.protocol) {
      return false;
    }

    // IP matching (simplified CIDR support)
    if (!this.ipMatches(packet.sourceIp, rule.sourceIp)) {
      return false;
    }

    if (!this.ipMatches(packet.destinationIp, rule.destinationIp)) {
      return false;
    }

    // Port matching
    if (rule.sourcePort && rule.sourcePort !== packet.sourcePort) {
      return false;
    }

    if (rule.destinationPort && rule.destinationPort !== packet.destinationPort) {
      return false;
    }

    // Direction check (simplified)
    if (rule.direction !== 'BOTH') {
      // In a real implementation, you'd check packet direction
    }

    return true;
  }

  private ipMatches(ip: string, ruleIp: string): boolean {
    if (ruleIp === '0.0.0.0/0') return true;
    
    // Simple IP matching (for production, use ipaddr.js or similar)
    if (ruleIp.includes('/')) {
      // Basic CIDR matching
      const [network, prefix] = ruleIp.split('/');
      return this.isIpInRange(ip, network, parseInt(prefix));
    }
    
    return ip === ruleIp;
  }

  private isIpInRange(ip: string, network: string, prefix: number): boolean {
    // Simplified CIDR check - use a proper library for production
    const ipParts = ip.split('.').map(Number);
    const networkParts = network.split('.').map(Number);
    
    for (let i = 0; i < 4; i++) {
      const mask = (prefix > 8 * i) ? 
        (prefix - 8 * i > 8 ? 255 : 256 - Math.pow(2, 8 - (prefix - 8 * i))) : 0;
      
      if ((ipParts[i] & mask) !== (networkParts[i] & mask)) {
        return false;
      }
    }
    
    return true;
  }

  private async logTraffic(packet: any, action: string, ruleId?: string) {
    const geo = geoip.lookup(packet.sourceIp);
    
    const logEntry = {
      timestamp: new Date(),
      sourceIp: packet.sourceIp,
      destinationIp: packet.destinationIp,
      protocol: packet.protocol,
      sourcePort: packet.sourcePort,
      destinationPort: packet.destinationPort,
      action,
      ruleId,
      bytes: packet.bytes || 0,
      packetCount: 1,
      country: geo?.country,
      city: geo?.city,
      isThreat: false
    };

    await TrafficLogModel.create(logEntry);
  }

  private async detectThreats(packet: any) {
    // Detect port scanning
    const scanKey = `scan:${packet.sourceIp}`;
    const scanCount = await this.redisClient.incr(scanKey);
    await this.redisClient.expire(scanKey, 60);
    
    if (scanCount > 100) {
      this.threatIps.add(packet.sourceIp);
      await this.logThreat(packet, 'PORT_SCAN');
    }

    // Detect SYN flood
    if (packet.protocol === 'TCP' && packet.flags?.includes('SYN')) {
      const synKey = `syn:${packet.sourceIp}`;
      const synCount = await this.redisClient.incr(synKey);
      await this.redisClient.expire(synKey, 10);
      
      if (synCount > 50) {
        this.threatIps.add(packet.sourceIp);
        await this.logThreat(packet, 'SYN_FLOOD');
      }
    }
  }

  private async logThreat(packet: any, threatType: string) {
    await TrafficLogModel.updateMany(
      { sourceIp: packet.sourceIp, timestamp: { $gte: new Date(Date.now() - 60000) } },
      { isThreat: true, threatType }
    );
  }

  private async isRateLimited(ip: string): Promise<boolean> {
    const key = `ratelimit:${ip}`;
    const current = await this.redisClient.incr(key);
    
    if (current === 1) {
      await this.redisClient.expire(key, 60);
    }
    
    return current > 100;
  }

  async loadThreatIntelligence() {
    for (const feed of config.threatIntelFeeds) {
      try {
        const response = await fetch(feed);
        const text = await response.text();
        const ips = text.split('\n')
          .filter(ip => ip && !ip.startsWith('#'))
          .map(ip => ip.trim());
        
        ips.forEach(ip => this.threatIps.add(ip));
        console.log(`Loaded ${ips.length} threat IPs from ${feed}`);
      } catch (error) {
        console.error(`Failed to load threat feed ${feed}:`, error);
      }
    }
  }

  async addRule(ruleData: Partial<FirewallRule>) {
    const rule = new FirewallRuleModel(ruleData);
    await rule.save();
    
    if (rule.enabled) {
      this.rules.set(rule._id.toString(), rule.toObject());
    }
    
    return rule;
  }

  async updateRule(id: string, updates: Partial<FirewallRule>) {
    const rule = await FirewallRuleModel.findByIdAndUpdate(id, updates, { new: true });
    
    if (rule) {
      if (rule.enabled) {
        this.rules.set(rule._id.toString(), rule.toObject());
      } else {
        this.rules.delete(rule._id.toString());
      }
    }
    
    return rule;
  }

  async deleteRule(id: string) {
    await FirewallRuleModel.findByIdAndDelete(id);
    this.rules.delete(id);
  }

  async getStatistics(): Promise<any> {
    const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);
    
    const [
      totalRules,
      activeRules,
      blockedToday,
      allowedToday,
      threatsDetected,
      topSourceIps,
      topDestinations
    ] = await Promise.all([
      FirewallRuleModel.countDocuments(),
      FirewallRuleModel.countDocuments({ enabled: true }),
      TrafficLogModel.countDocuments({ 
        action: 'DROP', 
        timestamp: { $gte: oneDayAgo } 
      }),
      TrafficLogModel.countDocuments({ 
        action: 'ACCEPT', 
        timestamp: { $gte: oneDayAgo } 
      }),
      TrafficLogModel.countDocuments({ 
        isThreat: true, 
        timestamp: { $gte: oneDayAgo } 
      }),
      TrafficLogModel.aggregate([
        { $match: { timestamp: { $gte: oneDayAgo } } },
        { $group: { _id: '$sourceIp', count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ]),
      TrafficLogModel.aggregate([
        { $match: { timestamp: { $gte: oneDayAgo } } },
        { $group: { _id: '$destinationIp', count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 10 }
      ])
    ]);

    return {
      totalRules,
      activeRules,
      blockedToday,
      allowedToday,
      threatsDetected,
      topSourceIps: topSourceIps.map((item: any) => ({ ip: item._id, count: item.count })),
      topDestinations: topDestinations.map((item: any) => ({ ip: item._id, count: item.count }))
    };
  }
}

export const firewallService = new FirewallService();

export async function setupFirewall() {
  await firewallService.initialize();
}