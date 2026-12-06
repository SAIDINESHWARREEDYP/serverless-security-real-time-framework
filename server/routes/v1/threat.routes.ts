import { Router } from 'express';
import { threatController } from '../../controllers/threat.controller.ts';
import { authenticateMiddleware } from '../../middleware/authenticate.ts';
import { requireRole } from '../../middleware/authorize.ts';

const router = Router();

router.get('/alerts', authenticateMiddleware, threatController.getAlerts);
router.post(
  '/alerts/:id/ack',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Security Analyst', 'Admin'),
  threatController.ackAlert
);
router.post('/scan', authenticateMiddleware, threatController.scanPayload);

export default router;
