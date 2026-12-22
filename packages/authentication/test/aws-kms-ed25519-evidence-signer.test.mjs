import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signEd25519, verify as verifyEd25519 } from 'node:crypto';
import { createAwsKmsEd25519EvidenceSigner } from '../src/aws-kms-ed25519-evidence-signer.mjs';

const keyArn='arn:aws:kms:eu-north-1:123456789012:key/12345678-1234-1234-1234-123456789012';
const scope={
  keyId:'mas-evidence-key-a',serviceIdentity:'mas',tenantId:'tenant-a',
  authorityId:'authority-a',purpose:'mas-subject-link',
};

function commands(pair,{state='Enabled',keySpec='ECC_NIST_EDWARDS25519',usage='SIGN_VERIFY',algorithms=['EDDSA']}={}) {
  class DescribeKeyCommand { constructor(input){this.input=input;} }
  class GetPublicKeyCommand { constructor(input){this.input=input;} }
  class SignCommand { constructor(input){this.input=input;} }
  const calls=[];
  const kmsClient={
    async send(command) {
      calls.push(command);
      if(command instanceof DescribeKeyCommand) return {KeyMetadata:{
        Arn:keyArn,KeyState:state,KeyUsage:usage,KeySpec:keySpec,
      }};
      if(command instanceof GetPublicKeyCommand) return {
        KeyId:keyArn,KeySpec:keySpec,KeyUsage:usage,SigningAlgorithms:algorithms,
        PublicKey:pair.publicKey.export({type:'spki',format:'der'}),
      };
      if(command instanceof SignCommand) return {
        Signature:signEd25519(null,command.input.Message,pair.privateKey),
      };
      throw new Error('Unexpected KMS command.');
    },
  };
  return {kmsClient,DescribeKeyCommand,GetPublicKeyCommand,SignCommand,calls};
}

test('AWS KMS signer verifies key metadata and registry public key before Ed25519 signing',async()=>{
  const pair=generateKeyPairSync('ed25519');
  const c=commands(pair);
  const signer=createAwsKmsEd25519EvidenceSigner({
    ...c,
    resolveKeyArn:async input=>{
      assert.deepEqual(input,{...scope});
      return keyArn;
    },
  });
  const message=Buffer.from('MAS DII evidence payload');
  const signature=await signer.sign({
    ...scope,algorithm:'EDDSA',signingInput:message,
    publicKeySpkiPem:pair.publicKey.export({type:'spki',format:'pem'}).toString(),
  });
  assert.equal(signature.length,64);
  assert.equal(verifyEd25519(null,message,pair.publicKey,signature),true);
  assert.deepEqual(c.calls.map(x=>x.constructor.name),[
    'DescribeKeyCommand','GetPublicKeyCommand','SignCommand',
  ]);
  assert.deepEqual(c.calls[2].input,{
    KeyId:keyArn,Message:message,MessageType:'RAW',SigningAlgorithm:'EDDSA',
  });
});

test('AWS KMS signer rejects a KMS key whose public key differs from the active MAS registry key',async()=>{
  const pair=generateKeyPairSync('ed25519');
  const other=generateKeyPairSync('ed25519');
  const c=commands(other);
  const signer=createAwsKmsEd25519EvidenceSigner({...c,resolveKeyArn:async()=>keyArn});
  await assert.rejects(signer.sign({
    ...scope,algorithm:'EDDSA',signingInput:Buffer.from('payload'),
    publicKeySpkiPem:pair.publicKey.export({type:'spki',format:'pem'}).toString(),
  }),/does not match/);
  assert.equal(c.calls.some(x=>x instanceof c.SignCommand),false);
});

test('AWS KMS signer rejects disabled, wrong-spec and non-EdDSA KMS keys',async()=>{
  const pair=generateKeyPairSync('ed25519');
  for(const options of [
    {state:'Disabled'},
    {keySpec:'ECC_NIST_P256'},
    {usage:'ENCRYPT_DECRYPT'},
    {algorithms:['ECDSA_SHA_256']},
  ]) {
    const c=commands(pair,options);
    const signer=createAwsKmsEd25519EvidenceSigner({...c,resolveKeyArn:async()=>keyArn});
    await assert.rejects(signer.sign({
      ...scope,algorithm:'EDDSA',signingInput:Buffer.from('payload'),
      publicKeySpkiPem:pair.publicKey.export({type:'spki',format:'pem'}).toString(),
    }));
    assert.equal(c.calls.some(x=>x instanceof c.SignCommand),false);
  }
});

test('AWS KMS signer rejects non-MAS scope, unsupported algorithm and invalid KMS ARN',async()=>{
  const pair=generateKeyPairSync('ed25519');
  const c=commands(pair);
  const signer=createAwsKmsEd25519EvidenceSigner({...c,resolveKeyArn:async()=>keyArn});
  const input={...scope,algorithm:'EDDSA',signingInput:Buffer.from('payload'),
    publicKeySpkiPem:pair.publicKey.export({type:'spki',format:'pem'}).toString()};
  await assert.rejects(signer.sign({...input,serviceIdentity:'other'}),/service identity/);
  await assert.rejects(signer.sign({...input,algorithm:'ES256'}),/EdDSA/);
  const bad=createAwsKmsEd25519EvidenceSigner({...c,resolveKeyArn:async()=> 'not-an-arn'});
  await assert.rejects(bad.sign(input),/KMS key ARN/);
});
