import { Router } from 'express';
import { authenticateMiddleware } from '../../middleware/authenticate.ts';
import { requireRole } from '../../middleware/authorize.ts';
import { aiController } from '../../controllers/ai.controller.ts';

const router = Router();

const PRIVILEGED_SECOPS_ROLES = [
  'Super Administrator',
  'Security Administrator',
  'Security Analyst',
  'Auditor',
  'Admin'
] as const;

router.get('/status', authenticateMiddleware, aiController.getStatus);
router.post('/inspect-payload', authenticateMiddleware, aiController.inspectPayload);
router.post('/triage-stream', authenticateMiddleware, aiController.triageStream);
router.post('/policy-advisor', authenticateMiddleware, requireRole(...PRIVILEGED_SECOPS_ROLES), aiController.advisePolicies);
router.post('/executive-brief', authenticateMiddleware, requireRole(...PRIVILEGED_SECOPS_ROLES), aiController.executiveBrief);

export default router;
