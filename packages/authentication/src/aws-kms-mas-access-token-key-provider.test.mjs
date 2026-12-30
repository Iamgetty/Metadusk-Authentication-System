import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createAwsKmsMasAccessTokenKeyProvider } from './aws-kms-mas-access-token-key-provider.mjs';

const keyArn='arn:aws:kms:eu-north-1:661406600284:key/2f87164b-f11d-451b-8a64-f3b57f2b0c61';
class DescribeKeyCommand { constructor(input){this.input=input;} }
class GetPublicKeyCommand { constructor(input){this.input=input;} }
class SignCommand { constructor(input){this.input=input;} }

function providerFor(send) {
  return createAwsKmsMasAccessTokenKeyProvider({
    kmsClient:{send},
    DescribeKeyCommand,GetPublicKeyCommand,SignCommand,
    keyRegistry:[{kid:'mas-access-token-ed25519-v1',keyArn,status:'active'}],
  });
}

test('KMS access-token provider satisfies public JWKS readiness contract',async()=>{
  const {publicKey}=generateKeyPairSync('ed25519');
  const publicDer=publicKey.export({format:'der',type:'spki'});
  const client=providerFor(async command=>{
    if(command instanceof DescribeKeyCommand) return {KeyMetadata:{Arn:keyArn,KeyState:'Enabled',KeyUsage:'SIGN_VERIFY',KeySpec:'ECC_NIST_EDWARDS25519'}};
    if(command instanceof GetPublicKeyCommand) return {KeyId:keyArn,KeySpec:'ECC_NIST_EDWARDS25519',KeyUsage:'SIGN_VERIFY',SigningAlgorithms:['ED25519_SHA_512'],PublicKey:publicDer};
    throw new Error('Unexpected KMS command');
  });
  assert.equal(await client.healthCheck(),true);
  const keys=await client.listPublicKeys();
  assert.equal(keys.length,1);
  assert.equal(keys[0].kid,'mas-access-token-ed25519-v1');
  assert.equal(keys[0].publicKey.asymmetricKeyType,'ed25519');
});

test('KMS JWKS readiness fails closed when key metadata or public key lookup fails',async()=>{
  const unavailable=providerFor(async()=>{throw new Error('kms unavailable');});
  assert.equal(await unavailable.healthCheck(),false);
});
