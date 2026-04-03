const config = {
  port: process.env.PORT || 3000,
  mongoUri: process.env.MONGO_URI || 'mongodb://localhost:27017/firewall',
  redisUrl: process.env.REDIS_URL || 'redis://localhost:6379',
  jwtSecret: process.env.JWT_SECRET || 'your-secret-key',
  frontendUrl: process.env.FRONTEND_URL || 'http://localhost:3001',
  nodeEnv: process.env.NODE_ENV || 'development',
  enableIptables: process.env.ENABLE_IPTABLES === 'true',
  threatIntelFeeds: [
    'https://lists.blocklist.de/lists/all.txt',
    'https://rules.emergingthreats.net/blockrules/compromised-ips.txt'
  ],
  rateLimit: {
    windowMs: 15 * 60 * 1000,
    max: 100
  }
};

export default config;