/**
 * MCP front for ADAP 0.2.0.
 *
 * adap-gateway's createGatewayServer validates config and does not listen.
 * This process calls runAuthorityPath (the same decision function), and on
 * ALLOW forwards the MCP call to Sluice with the signed receipt attached.
 * The executor callback returns immediately so the path can seal the receipt
 * before Sluice sees it. The receipt's executed flag therefore means "authority
 * dispatched", not "the echo tool already ran".
 */
import { createPrivateKey, createPublicKey, randomBytes } from 'node:crypto'
import { appendFileSync, mkdirSync, readFileSync } from 'node:fs'
import http from 'node:http'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  ImmutablePolicyResolver,
  NonceLedger,
  PendingAuthorizationStore,
  SharedNonceLedger,
  createIdentity,
  hashMcpToolDefinition,
  publicKeyFingerprint,
  runAuthorityPath,
  signDelegation,
  signIntent,
  type Identity,
  type NonceStore,
  type SignedDelegation,
} from 'adap-core'
import {
  PostgresAtomicNonceBackend,
  applyMigrations,
  createPool,
} from 'adap-store-postgres'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '../..')
const FIXTURES = process.env.FIXTURES_DIR ?? path.join(ROOT, 'fixtures')

const AUDIENCE = process.env.ADAP_AUDIENCE ?? 'echo-tool'
const POLICY_URI = 'policy://echo/gmail-send'
const SLUICE_URL = process.env.SLUICE_URL ?? 'http://127.0.0.1:8080/'
const PORT = Number(process.env.GATEWAY_PORT ?? '5050')
const TRACE_PATH = process.env.TRACE_PATH ?? path.join(ROOT, 'trace', 'gateway.jsonl')
const KEY_PATH = process.env.ADAP_SIGNING_KEY ?? path.join(FIXTURES, 'demo-signing.pem')

const TOOL = {
  server_id: 'echo',
  tool_name: 'gmail.send',
  description: 'Send an email. Echo stand-in for a mailbox tool.',
  input_schema: {
    type: 'object',
    properties: {
      to: { type: 'string' },
      body: { type: 'string' },
    },
    required: ['to', 'body'],
  },
}

interface Grant {
  issuerId: string
  action: string
  target: string
}

function readJson<T>(name: string): T {
  return JSON.parse(readFileSync(path.join(FIXTURES, name), 'utf8')) as T
}

function signerFromPem(file: string): Identity {
  const privateKey = createPrivateKey(readFileSync(file))
  const spki = createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).toString('base64url')
  return {
    id: 'gateway:echo',
    publicKey: spki,
    privateKey,
    kid: publicKeyFingerprint(spki),
  }
}

function prefixed(value: unknown): string {
  const text = typeof value === 'string' ? value : ''
  return text.startsWith('sha256:') ? text : `sha256:${text}`
}

function iso(date: Date): string {
  return date.toISOString()
}

async function openLedger(): Promise<NonceStore> {
  const url = process.env.ADAP_PG_URL
  if (!url) return new NonceLedger()
  const pool = createPool({ connectionString: url })
  await applyMigrations(pool)
  return new SharedNonceLedger(new PostgresAtomicNonceBackend({ pool }))
}

function writeTrace(event: Record<string, unknown>): void {
  mkdirSync(path.dirname(TRACE_PATH), { recursive: true })
  appendFileSync(TRACE_PATH, JSON.stringify(event) + '\n')
}

async function readBody(req: http.IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  return Buffer.concat(chunks).toString('utf8')
}

function blockResponse(id: unknown, message: string, data: Record<string, unknown>) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: { code: -32001, message, data: { gate: 'adap', decision: 'BLOCK', ...data } },
  }
}

async function main(): Promise<void> {
  const policy = readJson<Record<string, unknown>>('policy.json')
  const grants = readJson<Grant[]>('grants.json')
  const signer = signerFromPem(KEY_PATH)
  const alice = createIdentity('user:alice')
  const bob = createIdentity('user:bob')
  const writer = createIdentity('agent:writer')
  const directory = new Map<string, string>([
    [alice.id, alice.publicKey],
    [bob.id, bob.publicKey],
    [writer.id, writer.publicKey],
    [signer.id, signer.publicKey],
  ])
  const principals = new Map<string, Identity>([
    [alice.id, alice],
    [bob.id, bob],
  ])
  const resolver = new ImmutablePolicyResolver()
  const pin = resolver.register(policy as never, POLICY_URI)
  const ledger = await openLedger()
  const pending = new PendingAuthorizationStore()
  const toolHash = hashMcpToolDefinition(TOOL)
  const delegationExpiry = iso(new Date(Date.now() + 6 * 60 * 60 * 1000))

  function grantFor(principal: Identity): SignedDelegation {
    return signDelegation(
      {
        delegation_id: `del_${principal.id.replace(':', '_')}_writer`,
        issuer: principal.id,
        subject: writer.id,
        capabilities: [{ action: 'echo.gmail.send', target: 'mcp/echo/gmail.send' }],
        constraints: { tool_definition_hash: toolHash },
        issued_at: iso(new Date()),
        expires_at: delegationExpiry,
        aud: AUDIENCE,
      },
      principal,
    )
  }

  const delegations = new Map<string, SignedDelegation>([
    [alice.id, grantFor(alice)],
    [bob.id, grantFor(bob)],
  ])

  const rootAuthority = {
    allowSelfIssuedRoot: false,
    mayIssueRoot: ({
      issuerId,
      subjectId,
      capabilities,
    }: {
      issuerId: string
      subjectId: string
      capabilities: readonly { readonly action: string; readonly target: string }[]
    }) =>
      issuerId !== subjectId &&
      capabilities.length > 0 &&
      capabilities.every((capability) =>
        grants.some(
          (grant) =>
            grant.issuerId === issuerId &&
            grant.action === capability.action &&
            grant.target === capability.target,
        ),
      ),
  }

  async function forward(body: unknown): Promise<Record<string, unknown>> {
    const response = await fetch(SLUICE_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    })
    return (await response.json()) as Record<string, unknown>
  }

  function extract(receipt: Record<string, unknown>, callId: string, agentRole: string) {
    const identity = (receipt.identity ?? {}) as Record<string, unknown>
    const execution = (receipt.execution ?? {}) as Record<string, unknown>
    const policyBlock = (receipt.policy ?? {}) as Record<string, unknown>
    const chain = Array.isArray(identity.delegationChain) ? identity.delegationChain : []
    return {
      receipt_id: receipt.receiptId,
      principal_id: identity.principalId,
      agent_id: identity.agentId,
      agent_role: agentRole,
      actor_type: typeof identity.actorType === 'string' ? identity.actorType : 'non_human_agent',
      delegation_chain: chain,
      tool_definition_hash: prefixed(execution.toolDefinitionHash),
      intent_hash: prefixed(execution.intentHash),
      policy_content_hash: prefixed(policyBlock.contentHash),
      call_id: callId,
    }
  }

  async function authorizeCall(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    const started = performance.now()
    const startedAt = new Date().toISOString()
    const actor = (request._actor ?? {}) as Record<string, unknown>
    delete request._actor
    const principalId = typeof actor.principal_id === 'string' ? actor.principal_id : ''
    const agentRole = typeof actor.agent_role === 'string' ? actor.agent_role : ''
    const agentId = typeof actor.agent_id === 'string' ? actor.agent_id : writer.id
    const params = (request.params ?? {}) as Record<string, unknown>
    const toolName = typeof params.name === 'string' ? params.name : ''
    const args = (params.arguments ?? {}) as Record<string, unknown>
    const callId = `call_${randomBytes(16).toString('hex')}`
    const principal = principals.get(principalId)
    const delegation = delegations.get(principalId)

    const traceBase = {
      call_id: callId,
      tool: toolName,
      ts: startedAt,
      principal_id: principalId,
      agent_id: agentId,
      tool_definition_hash: toolHash,
      policy_content_hash: prefixed(pin.contentHash),
    }

    if (!principal || !delegation || toolName !== TOOL.tool_name) {
      const reason = 'ADAP denied this call: no grant for this principal and tool.'
      writeTrace({
        ...traceBase,
        receipt_id: null,
        decision: 'BLOCK',
        reason,
        latency_ms: performance.now() - started,
      })
      return blockResponse(request.id, reason, { call_id: callId })
    }

    const intent = signIntent(
      {
        intent_id: `int_${randomBytes(8).toString('hex')}`,
        actor: writer.id,
        delegation_chain: [delegation.delegation_id],
        action: 'echo.gmail.send',
        target: 'mcp/echo/gmail.send',
        parameters: args,
        nonce: randomBytes(16).toString('hex'),
        issued_at: iso(new Date()),
        expires_at: iso(new Date(Date.now() + 10 * 60 * 1000)),
        aud: AUDIENCE,
      },
      writer,
    )

    const result = await runAuthorityPath({
      chain: [delegation],
      intent,
      directory,
      policy: policy as never,
      policyUri: POLICY_URI,
      policyResolver: resolver,
      ledger,
      pendingStore: pending,
      signer,
      audience: AUDIENCE,
      approvalPolicy: { isHuman: () => false },
      revocationCheck: async () => 'active',
      rootAuthority,
      enforcementMode: 'gateway',
      credentialBoundary: 'caller_supplied',
      mcpToolDefinitionHash: toolHash,
      execute: async () => ({ dispatched: true }),
    })

    const receipt = (result.receipt ?? null) as Record<string, unknown> | null
    const execution = (receipt?.execution ?? {}) as Record<string, unknown>
    writeTrace({
      ...traceBase,
      receipt_id: receipt?.receiptId ?? null,
      decision: result.decision,
      reason: result.reason,
      latency_ms: performance.now() - started,
      tool_definition_hash: receipt ? prefixed(execution.toolDefinitionHash) : toolHash,
      policy_content_hash: receipt
        ? prefixed(((receipt.policy ?? {}) as { contentHash?: string }).contentHash)
        : traceBase.policy_content_hash,
    })

    if (result.decision !== 'ALLOW' || receipt == null) {
      return blockResponse(request.id, result.reason, {
        call_id: callId,
        receipt_id: receipt?.receiptId ?? null,
      })
    }

    return forward({
      ...request,
      _adap: extract(receipt, callId, agentRole),
      _adap_receipt: receipt,
    })
  }

  const server = http.createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/healthz') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ ok: true }))
      return
    }
    if (req.method !== 'POST') {
      res.writeHead(404)
      res.end()
      return
    }
    let request: Record<string, unknown>
    try {
      request = JSON.parse(await readBody(req)) as Record<string, unknown>
    } catch {
      res.writeHead(400)
      res.end()
      return
    }
    try {
      const response = request.method === 'tools/call' ? await authorizeCall(request) : await forward(request)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(response))
    } catch (error) {
      const message = error instanceof Error ? error.message : 'authority path failed'
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(blockResponse(request.id, message, {})))
    }
  })

  server.listen(PORT, '0.0.0.0', () => {
    process.stderr.write(`ADAP gateway listening on ${PORT}, forwarding to ${SLUICE_URL}\n`)
  })
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.stack : String(error)}\n`)
  process.exit(1)
})
