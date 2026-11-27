import { compileGlob, filterPaths, matchGlob } from '../src/index.mjs';

const options = { policy: 'workspace' };
const compiled = compileGlob('src/**/*.{js,ts}', options);

console.log('direct match:', compiled.match('src/client/app.ts'));
console.log('helper match:', matchGlob('assets/*.svg', 'assets/logo.svg', options));
console.log('filtered:', filterPaths('src/**/*.js', [
  'src/index.js',
  'src/nested/util.js',
  'src/style.css',
  'test/index.test.js'
], options));
