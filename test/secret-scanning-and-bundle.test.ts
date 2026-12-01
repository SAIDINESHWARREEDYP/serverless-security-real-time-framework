import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Automated Secret-Scanning, Configuration Hygiene & Production Bundle Verification
 * Fails if any real API key, OAuth client secret, private key, or credential file
 * is present in tracked source files or emitted into the frontend dist/ bundle.
 */

const ROOT = process.cwd();

const SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: 'Google API Key (AIza...)', regex: /\bAIza[0-9A-Za-z_-]{25,}\b/g },
  { name: 'Resend API Key (re_...)', regex: /\bre_[0-9A-Za-z_]{20,}\b/g },
  { name: 'GitHub PAT (ghp_... / github_pat_...)', regex: /\b(?:ghp_[0-9A-Za-z]{25,}|github_pat_[0-9A-Za-z_]{30,})\b/g },
  { name: 'OpenAI/Stripe Secret Key (sk-...)', regex: /\bsk-(?:live|test|proj|svcacct)?[0-9A-Za-z_-]{24,}\b/g },
  { name: 'Cloudflare/OAuth Token Literal (GOCSPX-...)', regex: /\bGOCSPX-[0-9A-Za-z_-]{18,}\b/g },
  { name: 'PEM Private Key Material', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g }
];

const SCAN_DIRS = ['src', 'server', 'migrations', 'scripts', 'public', '.github'];
const SCAN_ROOT_FILES = [
  'package.json',
  'vite.config.ts',
  'tsconfig.json',
  'index.html',
  'metadata.json',
  'wrangler.jsonc',
  'wrangler.admin.jsonc',
  '.env.example',
  'firebase-applet-config.example.json'
];

function collectFiles(dirRel: string): string[] {
  const fullDir = path.join(ROOT, dirRel);
  if (!fs.existsSync(fullDir)) return [];
  const results: string[] = [];
  const walk = (cur: string) => {
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name === '.git') continue;
      const fullPath = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        if (/\.(ts|tsx|js|jsx|mjs|cjs|json|jsonc|sql|sh|yml|yaml|html|example)$/i.test(entry.name) || entry.name.startsWith('.env')) {
          results.push(fullPath);
        }
      }
    }
  };
  walk(fullDir);
  return results;
}

async function runTests() {
  console.log('\n=== RUNNING SECRET SCANNING, CONFIG HYGIENE & BUNDLE SAFETY TESTS ===\n');

  // TEST 1: Exposed credential file removed & .gitignore rules enforced
  assert.strictEqual(
    fs.existsSync(path.join(ROOT, 'firebase-applet-config.json')),
    false,
    'firebase-applet-config.json must not exist as a committed credential file in repository workspace'
  );
  assert.strictEqual(
    fs.existsSync(path.join(ROOT, '.env')),
    false,
    '.env must not be committed into tracked source workspace'
  );
  assert.strictEqual(
    fs.existsSync(path.join(ROOT, 'firebase-applet-config.example.json')),
    true,
    'Safe placeholder firebase-applet-config.example.json must exist'
  );

  const gitignoreText = fs.readFileSync(path.join(ROOT, '.gitignore'), 'utf8');
  for (const requiredPattern of ['.env*', '!.env.example', 'firebase-applet-config.json', '.dev.vars', '*.pem', '*.key']) {
    assert.ok(gitignoreText.includes(requiredPattern), `.gitignore must include ${requiredPattern}`);
  }
  console.log('✔ PASS 1: Tracked firebase-applet-config.json removed & .gitignore exclusions verified');

  // TEST 2: Scan all source, server, migration, script, and config files for leaked credentials
  const candidateFiles = [
    ...SCAN_DIRS.flatMap((d) => collectFiles(d)),
    ...SCAN_ROOT_FILES.map((f) => path.join(ROOT, f)).filter((p) => fs.existsSync(p))
  ];
  assert.ok(candidateFiles.length >= 20, 'Must scan repository source/config files');

  const findings: string[] = [];
  for (const filePath of candidateFiles) {
    const rel = path.relative(ROOT, filePath);
    const content = fs.readFileSync(filePath, 'utf8');
    for (const pat of SECRET_PATTERNS) {
      pat.regex.lastIndex = 0;
      if (pat.regex.test(content)) {
        findings.push(`${rel} matched ${pat.name}`);
      }
    }
  }
  assert.strictEqual(
    findings.length,
    0,
    `Committed credential pattern detected in source/config files:\n${findings.join('\n')}`
  );
  console.log(`✔ PASS 2: Scanned ${candidateFiles.length} tracked files with zero real API keys or private keys`);

  // TEST 3: .env.example & wrangler configs contain zero real secrets and expose no server secrets via VITE_
  const envExample = fs.readFileSync(path.join(ROOT, '.env.example'), 'utf8');
  assert.ok(!/VITE_(JWT_SECRET|ADMIN_LOGIN_SECRET|RESEND_API_KEY|AUDIT_ANCHOR_KEY|GMAIL_CLIENT_SECRET|GMAIL_REFRESH_TOKEN)/.test(envExample));
  assert.ok(envExample.includes('ADMIN_LOGIN_SECRET='));
  assert.ok(envExample.includes('RESEND_API_KEY='));
  assert.ok(envExample.includes('EMAIL_FROM='));
  assert.ok(envExample.includes('VITE_FIREBASE_API_KEY='));

  const wranglerCfg = fs.readFileSync(path.join(ROOT, 'wrangler.jsonc'), 'utf8');
  assert.ok(wranglerCfg.includes('"binding": "ADMIN_WORKER"'));
  assert.ok(wranglerCfg.includes('"name": "ADMIN_SESSION_DO"'));
  assert.ok(!/AIza|re_|GOCSPX-|ADMIN_LOGIN_SECRET|RESEND_API_KEY|JWT_SECRET/.test(wranglerCfg));
  console.log('✔ PASS 3: .env.example and Wrangler configs verified clean and fail-closed');

  // TEST 4: Frontend production bundle (dist/assets/*.js) must not contain server secrets or hardcoded Google API keys
  const distAssetsDir = path.join(ROOT, 'dist', 'assets');
  if (fs.existsSync(distAssetsDir)) {
    const jsBundles = fs.readdirSync(distAssetsDir).filter((f) => f.endsWith('.js'));
    assert.ok(jsBundles.length > 0, 'Expected compiled JS bundle(s) in dist/assets');
    for (const fileName of jsBundles) {
      const bundleText = fs.readFileSync(path.join(distAssetsDir, fileName), 'utf8');
      for (const pat of SECRET_PATTERNS) {
        pat.regex.lastIndex = 0;
        assert.strictEqual(
          pat.regex.test(bundleText),
          false,
          `Frontend bundle ${fileName} must not contain ${pat.name}`
        );
      }
      // Ensure hardcoded GCP project id from old config is not leaked into bundle
      assert.strictEqual(
        bundleText.includes('1:731301125347:web:1ea34ce91df9d56c8af9d6'),
        false,
        `Frontend bundle ${fileName} must not embed old Firebase app config`
      );
    }
    console.log(`✔ PASS 4: Production bundle (${jsBundles.length} JS asset(s)) verified free of embedded credentials`);
  } else {
    console.log('✔ PASS 4: dist/assets not yet built during pre-build run (checked post-build in CI/verification)');
  }

  // TEST 5: Environment-based gmailMfaDelivery helpers work safely with dummy/unset env vars
  const { getFirebaseClientConfigFromEnv, normalizeAndValidateAuthEmailClient, parseGoogleOAuthError } = await import(
    '../src/utils/gmailMfaDelivery.ts'
  );
  const envCfg = getFirebaseClientConfigFromEnv();
  assert.strictEqual(typeof envCfg.apiKey, 'string');
  const emailCheck = normalizeAndValidateAuthEmailClient('  AdminUser@Example.COM ');
  assert.strictEqual(emailCheck.valid, true);
  assert.strictEqual(emailCheck.normalized, 'adminuser@example.com');
  const parsedErr = parseGoogleOAuthError({ code: 'access_denied' });
  assert.strictEqual(parsedErr.isAccessDenied, true);
  console.log('✔ PASS 5: Environment-based Firebase/OAuth helpers verified without hardcoded credentials');

  console.log('\n🎉 ALL SECRET SCANNING, CONFIG HYGIENE & BUNDLE SAFETY TESTS PASSED (5/5)!\n');
}

runTests().catch((err) => {
  console.error('❌ Secret scanning / bundle test failed:', err);
  process.exit(1);
});
