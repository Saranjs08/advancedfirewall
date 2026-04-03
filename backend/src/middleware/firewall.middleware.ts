import { Request, Response, NextFunction } from 'express';
import { firewallService } from '../services/firewall.service';

export const firewallMiddleware = async (req: Request, res: Response, next: NextFunction) => {
  const clientIp = req.ip || req.socket.remoteAddress;
  
  if (!clientIp) {
    return next();
  }

  try {
    // Create a mock packet for evaluation
    const packet = {
      sourceIp: clientIp,
      destinationIp: req.hostname || 'localhost',
      protocol: 'HTTP',
      sourcePort: req.socket.remotePort || 0,
      destinationPort: parseInt(req.get('host')?.split(':')[1] || '80'),
      bytes: parseInt(req.get('content-length') || '0')
    };

    const result = await firewallService.evaluatePacket(packet);
    
    if (result.action === 'DROP' || result.action === 'REJECT') {
      return res.status(403).json({ 
        error: 'Access denied by firewall',
        ruleId: result.ruleId 
      });
    }
    
    next();
  } catch (error) {
    console.error('Firewall middleware error:', error);
    next();
  }
};