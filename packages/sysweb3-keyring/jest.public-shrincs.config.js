const base = require('./jest.config');

// The shared unit setup loads transaction modules with a mocked UTXO
// fetcher. This qualification uses the real package, wallet-owned transport,
// coin selection and signer without replacing any wallet code.
module.exports = {
  ...base,
  setupFilesAfterEnv: [],
  testMatch: ['<rootDir>/test/public-shrincs-payment.integration.ts'],
};
