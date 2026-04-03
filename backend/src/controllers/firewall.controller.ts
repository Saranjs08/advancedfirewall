import { Request, Response } from 'express';
import { firewallService } from '../services/firewall.service';
import { FirewallRule } from '../models/FirewallRule';
import { z } from 'zod';

const ruleSchema = z.object({
  name: z.string().min(1),
  ruleType: z.enum(['ALLOW', 'BLOCK', 'RATE_LIMIT']),
  protocol: z.enum(['TCP', 'UDP', 'ICMP', 'ALL']),
  sourceIp: z.string().ip().or(z.literal('0.0.0.0/0')),
  sourcePort: z.number().min(1).max(65535).optional(),
  destinationIp: z.string().ip().or(z.literal('0.0.0.0/0')),
  destinationPort: z.number().min(1).max(65535).optional(),
  action: z.enum(['ACCEPT', 'DROP', 'REJECT', 'LOG']),
  direction: z.enum(['INBOUND', 'OUTBOUND', 'BOTH']),
  priority: z.number().min(0).max(1000),
  enabled: z.boolean().optional(),
  description: z.string().optional(),
  rateLimit: z.object({
    requestsPerMinute: z.number(),
    burstSize: z.number()
  }).optional()
});

export const getRules = async (req: Request, res: Response) => {
  try {
    const rules = await FirewallRule.find().sort({ priority: 1 });
    res.json(rules);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch rules' });
  }
};

export const getRuleById = async (req: Request, res: Response) => {
  try {
    const rule = await FirewallRule.findById(req.params.id);
    if (!rule) {
      return res.status(404).json({ error: 'Rule not found' });
    }
    res.json(rule);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch rule' });
  }
};

export const createRule = async (req: Request, res: Response) => {
  try {
    const validation = ruleSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ 
        error: 'Validation failed', 
        details: validation.error.errors 
      });
    }

    const rule = await firewallService.addRule(validation.data);
    res.status(201).json(rule);
  } catch (error) {
    res.status(500).json({ error: 'Failed to create rule' });
  }
};

export const updateRule = async (req: Request, res: Response) => {
  try {
    const validation = ruleSchema.partial().safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ 
        error: 'Validation failed', 
        details: validation.error.errors 
      });
    }

    const rule = await firewallService.updateRule(req.params.id, validation.data);
    if (!rule) {
      return res.status(404).json({ error: 'Rule not found' });
    }
    res.json(rule);
  } catch (error) {
    res.status(500).json({ error: 'Failed to update rule' });
  }
};

export const deleteRule = async (req: Request, res: Response) => {
  try {
    await firewallService.deleteRule(req.params.id);
    res.json({ message: 'Rule deleted successfully' });
  } catch (error) {
    res.status(500).json({ error: 'Failed to delete rule' });
  }
};

export const toggleRule = async (req: Request, res: Response) => {
  try {
    const { enabled } = req.body;
    const rule = await FirewallRule.findByIdAndUpdate(
      req.params.id,
      { enabled },
      { new: true }
    );
    
    if (!rule) {
      return res.status(404).json({ error: 'Rule not found' });
    }
    
    // Update in-memory rules
    if (enabled) {
      firewallService.rules.set(rule._id.toString(), rule.toObject());
    } else {
      firewallService.rules.delete(rule._id.toString());
    }
    
    res.json(rule);
  } catch (error) {
    res.status(500).json({ error: 'Failed to toggle rule' });
  }
};

export const getStatistics = async (req: Request, res: Response) => {
  try {
    const stats = await firewallService.getStatistics();
    res.json(stats);
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch statistics' });
  }
};

export const importRules = async (req: Request, res: Response) => {
  try {
    const { rules } = req.body;
    
    if (!Array.isArray(rules)) {
      return res.status(400).json({ error: 'Rules must be an array' });
    }

    const results = [];
    for (const ruleData of rules) {
      try {
        const validation = ruleSchema.safeParse(ruleData);
        if (validation.success) {
          const rule = await firewallService.addRule(validation.data);
          results.push({ success: true, rule });
        } else {
          results.push({ success: false, error: validation.error.errors });
        }
      } catch (error) {
        results.push({ success: false, error: error.message });
      }
    }

    res.json({ results });
  } catch (error) {
    res.status(500).json({ error: 'Failed to import rules' });
  }
};

export const exportRules = async (req: Request, res: Response) => {
  try {
    const rules = await FirewallRule.find();
    res.json({ rules });
  } catch (error) {
    res.status(500).json({ error: 'Failed to export rules' });
  }
};