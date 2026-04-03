import { Router } from 'express';
import {
  getRules,
  getRuleById,
  createRule,
  updateRule,
  deleteRule,
  toggleRule,
  getStatistics,
  importRules,
  exportRules
} from '../controllers/firewall.controller';
import { authMiddleware } from '../middleware/auth.middleware';

const router = Router();

// Apply auth middleware to all routes
router.use(authMiddleware);

router.get('/', getRules);
router.get('/stats', getStatistics);
router.get('/export', exportRules);
router.get('/:id', getRuleById);
router.post('/', createRule);
router.post('/import', importRules);
router.put('/:id', updateRule);
router.patch('/:id/toggle', toggleRule);
router.delete('/:id', deleteRule);

export default router;