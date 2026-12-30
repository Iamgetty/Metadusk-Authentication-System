import { verifyPassword as defaultVerifySecret } from '@metadusk/mas-credentials/password-verifier';

function decodeBasic(header) {
  if(typeof header!=='string'||header.length>8192) return null;
  const match=/^Basic ([A-Za-z0-9+/]+={0,2})$/i.exec(header);
  if(!match) return null;
  const encoded=match[1];
  const bytes=Buffer.from(encoded,'base64');
  if(bytes.toString('base64')!==encoded) return null;
  let decoded;
  try{decoded=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch{return null;}
  const separator=decoded.indexOf(':');
  if(separator<1) return null;
  const formDecode=value=>{
    try{return decodeURIComponent(value.replace(/\+/g,' '));}catch{return null;}
  };
  const clientId=formDecode(decoded.slice(0,separator));
  const secret=formDecode(decoded.slice(separator+1));
  if(!clientId||!secret||clientId.includes(':')) return null;
  return {clientId,secret};
}

/**
 * OAuth-style HTTP Basic client authentication backed by a durable client
 * credential repository. Tenant/client context is resolved only from the
 * verified stored credential; request JSON and forwarded headers are ignored.
 */
export function createMasBasicClientContextProvider({
  clientCredentialRepository,verifySecret=defaultVerifySecret,dummySecretVerifier,
}={}) {
  if(typeof clientCredentialRepository?.findClientCredential!=='function'||
      typeof clientCredentialRepository?.healthCheck!=='function') throw new TypeError('A durable MAS client credential repository is required.');
  if(typeof verifySecret!=='function') throw new TypeError('A bounded client-secret verifier is required.');
  if(typeof dummySecretVerifier!=='string'||!dummySecretVerifier) throw new TypeError('A dummy Argon2id verifier is required for unknown-client timing equalization.');
  return Object.freeze({
    async healthCheck(){
      try{return await clientCredentialRepository.healthCheck()===true;}catch{return false;}
    },
    async resolve(request){
      const credentials=decodeBasic(request?.headers?.authorization);
      if(!credentials) throw new Error('client_authentication_denied');
      const stored=await clientCredentialRepository.findClientCredential({clientId:credentials.clientId});
      const verifier=stored?.secretVerifier??dummySecretVerifier;
      let verified=false;
      try{verified=await verifySecret(credentials.secret,verifier)===true;}catch{verified=false;}
      if(!stored||stored.status!=='active'||!verified) throw new Error('client_authentication_denied');
      return Object.freeze({tenantId:stored.tenantId,clientId:stored.clientId});
    },
  });
}
