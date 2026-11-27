import { auditGlob, createPolicy, isSafeGlob, validateGlob } from '../src/index.mjs';

for (const pattern of ['artifacts/**/*.tgz', '../../*.pem', '/etc/passwd', '**/*.key']) {
  const report = auditGlob(pattern, { policy: 'strict' });
  console.log(pattern, 'safe=' + report.safe, report.findings.map((finding) => finding.code));
}

const custom = createPolicy('workspace', { dot: true, maxExpansions: 32 });
console.log('custom policy:', custom.name, custom.maxExpansions, custom.dot);
console.log('upload check:', isSafeGlob('uploads/images/*.png', { policy: 'upload' }));
validateGlob('uploads/images/*.png', { policy: 'upload' });
