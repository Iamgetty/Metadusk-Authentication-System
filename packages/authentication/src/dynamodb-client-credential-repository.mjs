import { GetCommand } from '@aws-sdk/lib-dynamodb';

function required(value,field,max=256) {
  if(typeof value!=='string'||!value||value.length>max||value.trim()!==value) throw new TypeError(field+' is invalid.');
}
function encoded(value){return Buffer.from(value,'utf8').toString('base64url');}

/** Read-only client credential lookup in the existing MAS DynamoDB single table. */
export class DynamoDbClientCredentialRepository {
  constructor({documentClient,tableName}={}) {
    if(typeof documentClient?.send!=='function') throw new TypeError('A DynamoDB document client is required.');
    required(tableName,'tableName');
    this.documentClient=documentClient;
    this.tableName=tableName;
  }
  async healthCheck(){
    try{
      await this.documentClient.send(new GetCommand({TableName:this.tableName,Key:{pk:'__MAS_HEALTHCHECK__',sk:'__MAS_HEALTHCHECK__'}}));
      return true;
    }catch{return false;}
  }
  async findClientCredential({clientId}={}) {
    required(clientId,'clientId');
    const response=await this.documentClient.send(new GetCommand({
      TableName:this.tableName,Key:{pk:'CLIENT#'+encoded(clientId),sk:'CREDENTIAL'},ConsistentRead:true,
    }));
    const item=response.Item;
    if(!item||item.entityType!=='client_credential'||item.clientId!==clientId||
        typeof item.tenantId!=='string'||!item.tenantId||
        !['active','disabled','revoked'].includes(item.status)||
        typeof item.secretVerifier!=='string') return null;
    return Object.freeze({
      clientId:item.clientId,tenantId:item.tenantId,status:item.status,secretVerifier:item.secretVerifier,
    });
  }
}
