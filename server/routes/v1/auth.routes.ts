import { Router } from 'express';
import { authController } from '../../controllers/auth.controller.ts';
import { loginRateLimitMiddleware } from '../../middleware/rateLimiter.ts';
import { authenticateMiddleware } from '../../middleware/authenticate.ts';
import { requireRole } from '../../middleware/authorize.ts';

const router = Router();

router.post('/login', loginRateLimitMiddleware, authController.login);
router.post('/mfa/verify', authController.verifyMfa);
router.post('/mfa/email/send', authController.sendEmailMfaOtp);
router.post('/mfa/enroll-challenge', authController.enrollChallenge);
router.post('/mfa/dispatch-payload', authController.prepareGmailDispatch);
router.post('/mfa/gmail-dispatch-audit', authController.gmailDispatchAudit);
router.post('/mfa/setup', authenticateMiddleware, authController.setupMfa);
router.post('/mfa/totp/enroll-start', authenticateMiddleware, authController.startTotpEnrollment);
router.post('/mfa/totp/confirm', authenticateMiddleware, authController.confirmTotpEnrollment);
router.post('/mfa/totp/import', authenticateMiddleware, authController.importTotpSecret);
router.post('/mfa/totp/remove', authenticateMiddleware, authController.removeTotpFactor);
router.post('/mfa/recovery/regenerate', authenticateMiddleware, authController.regenerateRecoveryCodes);
router.post('/mfa/recovery/notify-admin', authenticateMiddleware, authController.notifyAdminRecovery);
router.post('/email/verify-ownership', authController.verifyEmailOwnership);
router.get('/email/verify-ownership', authController.verifyEmailOwnership);
router.get('/email/status', authenticateMiddleware, authController.getMyEmailStatus);
router.post('/email/change-request', authenticateMiddleware, authController.requestEmailChange);
router.post('/email/resend-verification', authenticateMiddleware, authController.resendEmailVerification);
router.get('/email/provider-status', authController.getEmailProviderStatus);
router.post('/email/connectivity-test', authenticateMiddleware, authController.runSmtpConnectivityTest);
router.post('/register', authController.register);
router.post('/revoke-session', authenticateMiddleware, authController.revokeSession);
router.post('/change-password', authenticateMiddleware, authController.changePassword);
router.get('/me', authenticateMiddleware, authController.getMe);

export default router;
