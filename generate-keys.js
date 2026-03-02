const crypto = require('crypto');
const fs = require('fs');

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

console.log('===== PRIVATE KEY =====');
console.log(privateKey);
console.log('===== PUBLIC KEY =====');
console.log(publicKey);

// Save to files
fs.writeFileSync('./keys/private.pem', privateKey);
fs.writeFileSync('./keys/public.pem', publicKey);
console.log('\nKeys saved to ./keys/ directory');
