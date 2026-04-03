import mongoose from 'mongoose';

const trafficLogSchema = new mongoose.Schema({
  timestamp: {
    type: Date,
    required: true,
    default: Date.now,
    index: true
  },
  sourceIp: {
    type: String,
    required: true,
    index: true
  },
  destinationIp: {
    type: String,
    required: true,
    index: true
  },
  protocol: {
    type: String,
    required: true
  },
  sourcePort: {
    type: Number,
    required: true
  },
  destinationPort: {
    type: Number,
    required: true
  },
  action: {
    type: String,
    enum: ['ACCEPT', 'DROP', 'REJECT', 'LOG'],
    required: true
  },
  ruleId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'FirewallRule'
  },
  bytes: {
    type: Number,
    default: 0
  },
  packetCount: {
    type: Number,
    default: 1
  },
  country: {
    type: String
  },
  city: {
    type: String
  },
  isThreat: {
    type: Boolean,
    default: false
  },
  threatType: {
    type: String,
    enum: ['PORT_SCAN', 'SYN_FLOOD', 'DDoS', 'MALICIOUS_IP']
  }
}, {
  timestamps: true
});

// Add compound indexes for common queries
trafficLogSchema.index({ timestamp: -1, sourceIp: 1 });
trafficLogSchema.index({ isThreat: 1, timestamp: -1 });
trafficLogSchema.index({ action: 1, timestamp: -1 });

export const TrafficLog = mongoose.model('TrafficLog', trafficLogSchema);