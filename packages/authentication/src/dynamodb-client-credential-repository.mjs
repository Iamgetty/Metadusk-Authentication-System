import { GetCommand, PutCommand, UpdateCommand } from '@aws-sdk/lib-dynamodb';

function required(value,field,max=256) {
  if(typeof value!=='string'||!value||value.length>max||value.trim()!==value) throw new TypeError(field+' is invalid.');
}
function encoded(value){return Buffer.from(value,'utf8').toString('base64url');}
function validScopes(value){
  return Array.isArray(value)&&value.length>=1&&value.length<=256&&
    value.every(scope=>typeof scope==='string'&&scope.length>0&&scope.length<=256&&scope.trim()===scope&&
      /^[\x21\x23-\x5B\x5D-\x7E]+$/.test(scope))&&new Set(value).size===value.length;
}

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
  async createClientCredential({clientId,tenantId,secretVerifier,createdAt,audience,resource,requestedScopes}={}) {
    required(clientId,'clientId');
    required(tenantId,'tenantId');
    required(secretVerifier,'secretVerifier',512);
    required(createdAt,'createdAt',64);
    required(audience,'audience',1024);
    required(resource,'resource',1024);
    if(!validScopes(requestedScopes)) throw new TypeError('requestedScopes must be a unique, explicit scope list.');
    const item={
      pk:'CLIENT#'+encoded(clientId),sk:'CREDENTIAL',entityType:'client_credential',
      clientId,tenantId,status:'active',secretVerifier,audience,resource,requestedScopes:[...requestedScopes],version:1,createdAt,updatedAt:createdAt,
    };
    try {
      await this.documentClient.send(new PutCommand({
        TableName:this.tableName,Item:item,
        ConditionExpression:'attribute_not_exists(pk) AND attribute_not_exists(sk)',
      }));
      return Object.freeze({clientId,tenantId,status:'active',version:1,createdAt});
    } catch(error) {
      if(error?.name==='ConditionalCheckFailedException'||error?.name==='TransactionCanceledException') {
        throw new Error('MAS client identifier already exists.');
      }
      throw new Error('MAS client credential persistence is unavailable.');
    }
  }
  async disableClientCredential({clientId,expectedVersion,updatedAt}={}) {
    required(clientId,'clientId');required(updatedAt,'updatedAt',64);
    if(!Number.isSafeInteger(expectedVersion)||expectedVersion<1) throw new TypeError('expectedVersion is invalid.');
    try {
      await this.documentClient.send(new UpdateCommand({
        TableName:this.tableName,Key:{pk:'CLIENT#'+encoded(clientId),sk:'CREDENTIAL'},
        UpdateExpression:'SET #status = :disabled, #version = :nextVersion, #updatedAt = :updatedAt',
        ConditionExpression:'#entityType = :entityType AND #status = :active AND #version = :expectedVersion',
        ExpressionAttributeNames:{'#entityType':'entityType','#status':'status','#version':'version','#updatedAt':'updatedAt'},
        ExpressionAttributeValues:{':entityType':'client_credential',':active':'active',':disabled':'disabled',':expectedVersion':expectedVersion,':nextVersion':expectedVersion+1,':updatedAt':updatedAt},
      }));
      return true;
    } catch(error) {
      if(error?.name==='ConditionalCheckFailedException'||error?.name==='TransactionCanceledException') return false;
      throw new Error('MAS client credential disablement is unavailable.');
    }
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
        typeof item.secretVerifier!=='string'||typeof item.audience!=='string'||!item.audience||
        typeof item.resource!=='string'||!item.resource||!validScopes(item.requestedScopes)) return null;
    return Object.freeze({
      clientId:item.clientId,tenantId:item.tenantId,status:item.status,secretVerifier:item.secretVerifier,
      audience:item.audience,resource:item.resource,requestedScopes:Object.freeze([...item.requestedScopes]),
    });
  }
}
