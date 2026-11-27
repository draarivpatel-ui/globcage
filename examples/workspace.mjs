import { escapeGlob, matchGlob, matchWithinRoot } from '../src/index.mjs';

const root = '/srv/workspace';
const candidates = [
  'assets/logo.svg',
  'assets/icons/close.svg',
  '/srv/workspace/assets/img/banner.png',
  '../outside/secrets.pem',
  '/srv/workspace/../outside/secrets.pem'
];

console.log('contained matches:', matchWithinRoot(root, 'assets/**/*.svg', candidates, { policy: 'workspace' }));

const hostileName = 'report*[final]{draft}.txt';
const escaped = escapeGlob(hostileName);
console.log('escaped segment:', escaped);
console.log('round trip:', matchGlob('inbox/' + escaped, 'inbox/' + hostileName, { policy: 'workspace', protectSecrets: false }));
