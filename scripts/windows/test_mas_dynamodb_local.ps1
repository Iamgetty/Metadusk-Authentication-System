$ErrorActionPreference = "Stop"

$containerName = "mas-dynamodb-local-test"
$endpoint = "http://127.0.0.1:8000"
$testExitCode = 0

docker rm -f $containerName 2>$null | Out-Null
docker run --rm -d --name $containerName -p 8000:8000 amazon/dynamodb-local -jar DynamoDBLocal.jar -sharedDb -inMemory | Out-Null
if ($LASTEXITCODE -ne 0) {
  throw "Unable to start local DynamoDB container."
}

try {
  $env:DYNAMODB_LOCAL_ENDPOINT = $endpoint
  npm run test --workspace @metadusk/mas-authentication
  $testExitCode = $LASTEXITCODE
}
finally {
  Remove-Item Env:DYNAMODB_LOCAL_ENDPOINT -ErrorAction SilentlyContinue
  docker stop $containerName 2>$null | Out-Null
}

if ($testExitCode -ne 0) {
  exit $testExitCode
}
