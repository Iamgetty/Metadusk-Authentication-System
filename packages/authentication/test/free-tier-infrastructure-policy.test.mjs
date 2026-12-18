import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const templateUrl = new URL('../../../infrastructure/aws-mas-free-tier/mas-enrollment-table.yaml', import.meta.url);

test('MAS DynamoDB CloudFormation template stays inside the fixed provisioned free-tier design', async () => {
  const template = await readFile(templateUrl, 'utf8');
  assert.match(template, /BillingMode:\s*PROVISIONED/);
  assert.match(template, /ReadCapacityUnits:\s*25/);
  assert.match(template, /WriteCapacityUnits:\s*25/);
  assert.match(template, /TableClass:\s*STANDARD/);
  assert.match(template, /DeletionPolicy:\s*Retain/);
  assert.match(template, /UpdateReplacePolicy:\s*Retain/);
  assert.match(template, /SSEEnabled:\s*true/);
  assert.doesNotMatch(template, /PAY_PER_REQUEST|GlobalSecondaryIndexes|PointInTimeRecoverySpecification|KMSMasterKeyId/);
});

test('MAS free-tier table template does not silently provision unrelated paid infrastructure', async () => {
  const template = await readFile(templateUrl, 'utf8');
  assert.doesNotMatch(template, /AWS::ApiGateway|AWS::RDS|AWS::SecretsManager|AWS::KMS::Key|AWS::EC2::NatGateway|AWS::Lambda::Function/);
});
