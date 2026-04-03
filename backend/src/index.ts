import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { createServer } from 'http';
import { Server } from 'socket.io';
import dotenv from 'dotenv';
import mongoose from 'mongoose';
import { setupFirewall } from './services/firewall.service';
import { errorHandler } from './middleware/error-handler.middleware';
import { requestLogger } from './middleware/request-logger.middleware';
import firewallRoutes from './routes/firewall.routes';
import trafficRoutes from './routes/traffic.routes';
import authRoutes from './routes/auth.routes';
import config from './config';

dotenv.config();

const app = express();
const httpServer = createServer(app);
const io = new Server(httpServer, {
  cors: {
    origin: config.frontendUrl,
    credentials: true
  }
});

// Connect to MongoDB
mongoose.connect(config.mongoUri)
  .then(() => console.log('MongoDB connected'))
  .catch(err => console.error('MongoDB connection error:', err));

// Middleware
app.use(helmet());
app.use(cors({
  origin: config.frontendUrl,
  credentials: true
}));
app.use(express.json());
app.use(requestLogger);

// Rate limiting
import rateLimit from 'express-rate-limit';
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100
});
app.use('/api/', limiter);

// Routes
app.use('/api/auth', authRoutes);
app.use('/api/firewall', firewallRoutes);
app.use('/api/traffic', trafficRoutes);

// WebSocket for real-time updates
import { setupSocket } from './socket';
setupSocket(io);

// Error handler
app.use(errorHandler);

// Start server
const startServer = async () => {
  try {
    await setupFirewall();
    
    httpServer.listen(config.port, () => {
      console.log(`Firewall API running on port ${config.port}`);
    });
  } catch (error) {
    console.error('Failed to start server:', error);
    process.exit(1);
  }
};

startServer();