# Build from the repository root so npm can resolve the MAS workspaces.
FROM public.ecr.aws/lambda/nodejs:24

WORKDIR ${LAMBDA_TASK_ROOT}

# Copy workspace manifests and source together: the production composition
# imports the MAS authentication and message-signature workspace packages.
COPY package.json package-lock.json ./
COPY packages/ ./packages/
COPY services/ ./services/

RUN npm install --omit=dev --no-audit --no-fund \
    && npm cache clean --force

CMD ["services/mas-authentication-api/src/lambda-entrypoint.handler"]
