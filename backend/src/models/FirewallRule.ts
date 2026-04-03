import mongoose from 'mongoose';

const firewallRuleSchema = new mongoose.Schema({
  name: {
    type: String,
    required: true,
    trim: true
  },
  ruleType: {
    type: String,
    enum: ['ALLOW', 'BLOCK', 'RATE_LIMIT'],
    required: true
  },
  protocol: {
    type: String,
    enum: ['TCP', 'UDP', 'ICMP', 'ALL'],
    required: true
  },
  sourceIp: {
    type: String,
    required: true,
    default: '0.0.0.0/0'
  },
  sourcePort: {
    type: Number,
    min: 1,
    max: 65535
  },
  destinationIp: {
    type: String,
    required: true,
    default: '0.0.0.0/0'
  },
  destinationPort: {
    type: Number,
    min: 1,
    max: 65535
  },
  action: {
    type: String,
    enum: ['ACCEPT', 'DROP', 'REJECT', 'LOG'],
    required: true
  },
  direction: {
    type: String,
    enum: ['INBOUND', 'OUTBOUND', 'BOTH'],
    required: true
  },
  priority: {
    type: Number,
    required: true,
    default: 100
  },
  enabled: {
    type: Boolean,
    default: true
  },
  description: {
    type: String
  },
  rateLimit: {
    requestsPerMinute: Number,
    burstSize: Number
  }
}, {
  timestamps: true
});

// Add index for faster queries
firewallRuleSchema.index({ priority: 1, enabled: 1 });
firewallRuleSchema.index({ sourceIp: 1, destinationIp: 1 });

export const FirewallRule = mongoose.model('FirewallRule', firewallRuleSchema);