import { Router } from 'express';
import { analyticsController } from '../../controllers/analytics.controller.ts';
import { authenticateMiddleware } from '../../middleware/authenticate.ts';
import { requireRole } from '../../middleware/authorize.ts';

const router = Router();

router.get(
  '/overview',
  authenticateMiddleware,
  requireRole('Super Administrator', 'Security Administrator', 'Security Analyst', 'Auditor', 'Admin'),
  analyticsController.getOverview
);

export default router;
