import {randomBytes,createHash,generateKeyPairSync} from 'node:crypto';
const adminKey=randomBytes(32).toString('hex');
const digest=createHash('sha256').update(adminKey).digest('hex');
const vapid=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).privateKey.export({format:'jwk'});
console.log('ADMIN_KEY (for first login; keep yourself):\n'+adminKey);
console.log('\nOWNER_ACCESS_KEY_HASH (Cloudflare secret):\n'+digest);
console.log('\nVAPID_JWK (Cloudflare secret, copy full JSON on one line):\n'+JSON.stringify(vapid));
console.log('\nKeep these values private. Never paste them into GitHub, a commit, or a public issue.');
