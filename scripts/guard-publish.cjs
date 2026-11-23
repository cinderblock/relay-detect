// Refuse to publish from anywhere but CI. Releases go through `.github/workflows/release.yml`,
// which publishes with provenance from a clean checkout.
//
// No exceptions: even the 0.0.0 name claim ran from CI (claim-name.yml).

const { version } = require('../package.json');

if (process.env.GITHUB_ACTIONS === 'true' && process.env.CI === 'true') process.exit(0);

console.error(`Refusing to publish relay-detect@${version} outside CI.`);
console.error('Push a version tag (e.g. `git tag v' + version + ' && git push origin v' + version + '`) instead.');
process.exit(1);
