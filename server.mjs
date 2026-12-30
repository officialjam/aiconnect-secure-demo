// Serves the page, the MCP server at /api/mcp and the second-factor check at /api/verify.
//
// Every request to /api/* must come from this page: same origin, the visitor's session cookie, and a small body.
// The MCP server answers statelessly over Streamable HTTP, one server and transport per request, and hands each
// call to CloudConsole (lib/tools.mjs), which repeats the checks the page's approval rules make.

import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { MemoryApprovalTokenStore, issueApprovalToken } from '@tensorpass/aiconnect/approval-token';
import { CloudConsole, TOOLS, ToolError, VERIFIED_TOOLS, validateArguments } from './lib/tools.mjs';
import { newSecret, otpauthUri, totpChecker } from './lib/totp.mjs';
import { readSession, sameOrigin, securityHeaders, VerifyLimiter } from './lib/http.mjs';

const PORT = Number(process.env.PORT) || 7210;
const TOKEN_KEY = process.env.APPROVAL_TOKEN_KEY ? Buffer.from(process.env.APPROVAL_TOKEN_KEY, 'base64')
  : randomBytes(32);
if (TOKEN_KEY.length < 32) throw new Error('APPROVAL_TOKEN_KEY must hold at least 32 bytes, base64 encoded');
const TOTP_SECRET = process.env.TOTP_SECRET ?? newSecret();
const TOKEN_LIFETIME_MS = 5 * 60_000;
const MAX_BODY = 64 * 1024;

const checkCode = totpChecker(TOTP_SECRET);
const verifyLimiter = new VerifyLimiter({ attempts: 5, windowMs: 5 * 60_000 });
const cloud = new CloudConsole({
  tokenKey: TOKEN_KEY,
  tokenStore: new MemoryApprovalTokenStore(),
  audit: (entry) => console.log(`audit ${JSON.stringify(entry)}`),
});

const STATIC = {
  '/': ['public/index.html', 'text/html; charset=utf-8'],
  '/app.js': ['public/app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['public/style.css', 'text/css; charset=utf-8'],
  '/vendor/aiconnect-elements.js': ['public/vendor/aiconnect-elements.js', 'text/javascript; charset=utf-8'],
  '/vendor/aiconnect-mcp.js': ['public/vendor/aiconnect-mcp.js', 'text/javascript; charset=utf-8'],
};

function mcpServer(visitorId) {
  const server = new Server({ name: 'cloudops-guard', version: '0.1.0' }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));
  server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    try {
      const text = await cloud.call(params.name, params.arguments ?? {}, { visitorId, meta: params._meta ?? {} });
      return { content: [{ type: 'text', text }] };
    } catch (error) {
      const message = error instanceof ToolError ? error.message : 'The tool failed.';
      if (!(error instanceof ToolError)) console.error(error);
      return { isError: true, content: [{ type: 'text', text: message }] };
    }
  });
  return server;
}

async function readJson(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 4096) throw new ToolError('Body too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function json(response, status, body) {
  response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' })
    .end(JSON.stringify(body));
}

// The page's verifyAction posts the call and the code. The server checks the code, then signs a token bound to this
// tool, these exact arguments, this visitor and a five minute expiry. Only tools in VERIFIED_TOOLS get one.
async function handleVerify(request, response, visitorId) {
  if (request.method !== 'POST') return json(response, 405, { error: 'POST only' });
  if (!verifyLimiter.take(visitorId)) {
    return json(response, 429, { error: 'Too many attempts. Wait a few minutes.' });
  }
  let body;
  try {
    body = await readJson(request);
  } catch {
    return json(response, 400, { error: 'Bad request' });
  }
  const name = body?.call?.name;
  const args = body?.call?.arguments;
  if (!VERIFIED_TOOLS.has(name)) return json(response, 403, { error: 'This action cannot be approved here.' });
  try {
    validateArguments(name, args);
  } catch (error) {
    return json(response, 400, { error: error.message });
  }
  if (!checkCode(body?.code)) {
    console.log(`audit ${JSON.stringify({ at: new Date().toISOString(), visitor: visitorId, tool: name, outcome: 'factor-failed' })}`);
    return json(response, 403, { error: 'The code is wrong or was already used.' });
  }
  const token = issueApprovalToken(
    { toolName: name, arguments: args, visitorId, expiresAt: Date.now() + TOKEN_LIFETIME_MS }, TOKEN_KEY);
  return json(response, 200, { token });
}

async function handleMcp(request, response, visitorId) {
  if (Number(request.headers['content-length'] ?? 0) > MAX_BODY) return json(response, 413, { error: 'Too large' });
  const server = mcpServer(visitorId);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  response.on('close', () => {
    void transport.close();
    void server.close();
  });
  await server.connect(transport);
  await transport.handleRequest(request, response);
}

async function handleStatic(response, pathname, setCookie) {
  const file = STATIC[pathname];
  if (!file) return response.writeHead(404, securityHeaders()).end('Not found');
  const body = await readFile(new URL(file[0], import.meta.url));
  const headers = { ...securityHeaders(), 'content-type': file[1] };
  if (setCookie) headers['set-cookie'] = setCookie;
  response.writeHead(200, headers).end(body);
}

createServer((request, response) => {
  const { pathname } = new URL(request.url ?? '/', 'http://localhost');
  const session = readSession(request);
  let handled;
  if (pathname.startsWith('/api/')) {
    if (!sameOrigin(request)) return json(response, 403, { error: 'Cross-origin requests are refused' });
    if (!session.id || session.fresh) return json(response, 401, { error: 'Load the page first' });
    handled = pathname === '/api/mcp' ? handleMcp(request, response, session.id)
      : pathname === '/api/verify' ? handleVerify(request, response, session.id)
        : Promise.resolve(json(response, 404, { error: 'Not found' }));
  } else {
    handled = handleStatic(response, pathname, session.fresh ? session.cookie : undefined);
  }
  handled.catch((error) => {
    console.error(error);
    if (!response.headersSent) response.writeHead(500).end();
  });
}).listen(PORT, () => {
  console.log(`CloudOps Guard on http://localhost:${PORT}`);
  if (!process.env.TOTP_SECRET) {
    console.log('Add this to an authenticator app to approve key rotations (a new secret each start):');
    console.log(`  ${otpauthUri(TOTP_SECRET, 'demo', 'CloudOps Guard')}`);
  }
});
