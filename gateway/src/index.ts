/**
 * MCP front for ADAP 0.2.0.
 *
 * adap-gateway's createGatewayServer validates config and does not listen.
 * This process calls runAuthorityPath (the same decision function) on each
 * MCP request, then on ALLOW forwards the MCP call to Sluice with the signed
 * receipt attached.
 *
 * The caller presents a signed intent and a signed delegation chain. The
 * gateway holds no principal keys and does not sign on anyone's behalf. It
 * holds only its own receipt-signing key. The runtime directory is loaded
 * from fixtures/directory.json so authority-path verification has every
 * identity's public SPKI without the gateway being able to forge any of them.
 *
 * The executor callback returns immediately so the path can seal the receipt
 * before Sluice sees it. The receipt is an authorization record, so its
 * executed / dispatched flag means "authority dispatched", not "the echo tool
 * already ran". The tool outcome is written to the egress half of the trace.
 */
import { createHash, createPrivateKey, createPublicKey, randomBytes } from 'node:crypto'
import { appendFileSync, mkdirSync, readFileSync } from 'node:fs'
import http from 'node:http'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import {
  ImmutablePolicyResolver,
  NonceLedger,
  PendingAuthorizationStore,
  SharedNonceLedger,
  hashMcpToolDefinition,
  publicKeyFingerprint,
  runAuthorityPath,
  type Identity,
  type NonceStore,
  type SignedDelegation,
  type SignedIntent,
} from 'adap-core'
import {
  PostgresAtomicNonceBackend,
  applyMigrations,
  createPool,
} from 'adap-store-postgres'
import type { Pool } from 'pg'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '../..')
const FIXTURES = process.env.FIXTURES_DIR ?? path.join(ROOT, 'fixtures')

const AUDIENCE = process.env.ADAP_AUDIENCE ?? 'echo-tool'
const POLICY_URI = 'policy://echo/gmail-send'
const SLUICE_URL = process.env.SLUICE_URL ?? 'http://127.0.0.1:8080/'
const SLUICE_HOP_HEADER = 'X-Sluice-Authority'
const SLUICE_HOP_SECRET = process.env.SLUICE_HOP_SECRET ?? ''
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

/**
 * Canonical JSON string with recursively sorted keys. Used to compare the
 * parameters the caller signed in the intent against what the agent actually
 * sent in the MCP params.arguments, so a swapped body cannot ride a valid
 * signature through the gate.
 */
function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']'
  const record = value as Record<string, unknown>
  const keys = Object.keys(record).sort()
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(record[k])).join(',') + '}'
}

function iso(date: Date): string {
  return date.toISOString()
}

interface AdapStore {
  readonly ledger: NonceStore
  /** Null when running against the in-memory ledger (no Postgres). */
  readonly pool: Pool | null
}

async function openStore(): Promise<AdapStore> {
  const url = process.env.ADAP_PG_URL
  if (!url) return { ledger: new NonceLedger(), pool: null }
  const pool = createPool({ connectionString: url })
  await applyMigrations(pool)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS adap_grants (
      issuer_id TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT NOT NULL,
      PRIMARY KEY (issuer_id, action, target)
    )
  `)
  return { ledger: new SharedNonceLedger(new PostgresAtomicNonceBackend({ pool })), pool }
}

/** Idempotent seed so the demo stack boots with the grants it needs. */
async function seedGrantsIfEmpty(pool: Pool, seed: readonly Grant[]): Promise<void> {
  const { rows } = await pool.query<{ count: string }>(
    'SELECT COUNT(*)::text AS count FROM adap_grants',
  )
  if (Number(rows[0]?.count ?? '0') > 0) return
  for (const grant of seed) {
    await pool.query(
      'INSERT INTO adap_grants (issuer_id, action, target) VALUES ($1, $2, $3)',
      [grant.issuerId, grant.action, grant.target],
    )
  }
}

async function loadGrants(pool: Pool): Promise<Set<string>> {
  const { rows } = await pool.query<{
    issuer_id: string
    action: string
    target: string
  }>('SELECT issuer_id, action, target FROM adap_grants')
  const keys = new Set<string>()
  for (const row of rows) {
    keys.add(`${row.issuer_id}\u0001${row.action}\u0001${row.target}`)
  }
  return keys
}

function grantKey(issuerId: string, action: string, target: string): string {
  return `${issuerId}\u0001${action}\u0001${target}`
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
  const grantsSeed = readJson<Grant[]>('grants.json')
  const signer = signerFromPem(KEY_PATH)
  // Directory is loaded from disk, not generated. The gateway never holds
  // any principal's private key, so it cannot sign on their behalf. It only
  // knows their public SPKI for verification.
  const directoryRaw = readJson<Record<string, string>>('directory.json')
  const directory = new Map<string, string>(Object.entries(directoryRaw))
  if (!directory.has(signer.id)) {
    directory.set(signer.id, signer.publicKey)
  }
  const resolver = new ImmutablePolicyResolver()
  const pin = resolver.register(policy as never, POLICY_URI)
  const store = await openStore()
  const { ledger } = store
  const pending = new PendingAuthorizationStore()
  const toolHash = hashMcpToolDefinition(TOOL)

  // Grants live in one Postgres table. The gateway seeds the table from
  // fixtures/grants.json on first boot and then loads the whole set into
  // memory. mayIssueRoot is sync in adap-core 0.2.0, so the on-request path
  // is an in-memory lookup. Without Postgres (local tests) the seed itself
  // becomes the live set. Either way there is exactly one table of record.
  if (store.pool) {
    await seedGrantsIfEmpty(store.pool, grantsSeed)
  }
  const grantKeys: Set<string> = store.pool
    ? await loadGrants(store.pool)
    : new Set(grantsSeed.map((g) => grantKey(g.issuerId, g.action, g.target)))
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
    }) => {
      if (issuerId === subjectId) return false
      if (capabilities.length === 0) return false
      return capabilities.every((capability) =>
        grantKeys.has(grantKey(issuerId, capability.action, capability.target)),
      )
    },
  }

  async function forward(body: unknown): Promise<Record<string, unknown>> {
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (SLUICE_HOP_SECRET) {
      headers[SLUICE_HOP_HEADER] = SLUICE_HOP_SECRET
    }
    const response = await fetch(SLUICE_URL, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    })
    return (await response.json()) as Record<string, unknown>
  }

  function delegationChainHash(chain: readonly string[]): string {
    const body = JSON.stringify(chain)
    return 'sha256:' + createHash('sha256').update(body).digest('hex')
  }

  function extract(receipt: Record<string, unknown>, callId: string, agentRole: string) {
    const identity = (receipt.identity ?? {}) as Record<string, unknown>
    const execution = (receipt.execution ?? {}) as Record<string, unknown>
    const policyBlock = (receipt.policy ?? {}) as Record<string, unknown>
    const chain = Array.isArray(identity.delegationChain)
      ? (identity.delegationChain as string[])
      : []
    return {
      receipt_id: receipt.receiptId,
      principal_id: identity.principalId,
      agent_id: identity.agentId,
      agent_role: agentRole,
      actor_type: typeof identity.actorType === 'string' ? identity.actorType : 'non_human_agent',
      delegation_chain: chain,
      delegation_chain_hash: delegationChainHash(chain),
      tool_definition_hash: prefixed(execution.toolDefinitionHash),
      intent_hash: prefixed(execution.intentHash),
      policy_content_hash: prefixed(policyBlock.contentHash),
      policy_uri: typeof policyBlock.uri === 'string' ? (policyBlock.uri as string) : POLICY_URI,
      call_id: callId,
    }
  }

  function parseChain(value: unknown): SignedDelegation[] {
    if (!Array.isArray(value)) return []
    return value.map((entry) => entry as SignedDelegation)
  }

  async function authorizeCall(request: Record<string, unknown>): Promise<Record<string, unknown>> {
    const started = performance.now()
    const startedAt = new Date().toISOString()
    // The caller presents a signed intent and a signed delegation chain.
    // The gateway no longer mints these. The authority path verifies both
    // against the directory. See scripts/mint-fixtures.mjs for the one-shot
    // mint that produces the delegations, and agent_identity.py for the
    // intent signer the agent uses at runtime.
    const presentedIntent = request._intent as SignedIntent | undefined
    const presentedChain = parseChain(request._delegation_chain)
    delete request._intent
    delete request._delegation_chain
    // Legacy field — accepted only to produce a clean error until all callers
    // are updated. It is never trusted.
    delete request._actor

    const params = (request.params ?? {}) as Record<string, unknown>
    const toolName = typeof params.name === 'string' ? params.name : ''
    const callId = `call_${randomBytes(16).toString('hex')}`

    const presentedActor = typeof presentedIntent?.actor === 'string' ? presentedIntent.actor : ''
    const firstDelegation = presentedChain[0]
    const presentedPrincipal =
      typeof firstDelegation?.issuer === 'string' ? firstDelegation.issuer : ''
    const agentRole = 'writer'

    const traceBase = {
      call_id: callId,
      tool: toolName,
      ts: startedAt,
      principal_id: presentedPrincipal,
      agent_id: presentedActor,
      tool_definition_hash: toolHash,
      policy_content_hash: prefixed(pin.contentHash),
    }

    if (!presentedIntent || presentedChain.length === 0 || toolName !== TOOL.tool_name) {
      const reason = presentedIntent
        ? 'ADAP denied this call: missing signed delegation chain or unsupported tool.'
        : 'ADAP denied this call: request did not carry a signed _intent.'
      writeTrace({
        ...traceBase,
        receipt_id: null,
        decision: 'BLOCK',
        reason,
        latency_ms: performance.now() - started,
      })
      return blockResponse(request.id, reason, { call_id: callId })
    }

    // Swapped-body check. A valid signature over a benign _intent must not let
    // a caller forward a different MCP params.arguments. The intent's action
    // and parameters must line up with what the agent is actually invoking.
    const intentAction = typeof presentedIntent.action === 'string' ? presentedIntent.action : ''
    const requestedArgs = (params.arguments ?? {}) as Record<string, unknown>
    if (intentAction !== toolName) {
      const reason = 'ADAP denied this call: signed intent action does not match MCP tool name.'
      writeTrace({
        ...traceBase,
        receipt_id: null,
        decision: 'BLOCK',
        reason,
        latency_ms: performance.now() - started,
      })
      return blockResponse(request.id, reason, { call_id: callId })
    }
    if (canonicalJson(presentedIntent.parameters ?? {}) !== canonicalJson(requestedArgs)) {
      const reason =
        'ADAP denied this call: signed intent parameters do not match MCP params.arguments.'
      writeTrace({
        ...traceBase,
        receipt_id: null,
        decision: 'BLOCK',
        reason,
        latency_ms: performance.now() - started,
      })
      return blockResponse(request.id, reason, { call_id: callId })
    }

    const result = await runAuthorityPath({
      chain: presentedChain,
      intent: presentedIntent,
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
    const integrity = (receipt?.integrity ?? {}) as Record<string, unknown>
    const receiptHash =
      typeof integrity.contentHash === 'string' ? (integrity.contentHash as string) : null
    const latencyMs = performance.now() - started
    writeTrace({
      ...traceBase,
      receipt_id: receipt?.receiptId ?? null,
      receipt_hash: receiptHash,
      // The receipt is an authorization record. `authority_dispatched` is
      // what the gateway did, not whether the tool ran. The egress block
      // written to Sluice's audit carries the tool outcome. A signed BLOCK
      // receipt has a receipt but was not dispatched, so gate on the decision
      // too.
      authority_dispatched: result.decision === 'ALLOW' && receipt != null,
      decision: result.decision,
      rule: result.reason ?? null,
      reason: result.reason,
      latency_ms: latencyMs,
      tool_definition_hash: receipt ? prefixed(execution.toolDefinitionHash) : toolHash,
      policy_content_hash: receipt
        ? prefixed(((receipt.policy ?? {}) as { contentHash?: string }).contentHash)
        : traceBase.policy_content_hash,
      policy_uri: POLICY_URI,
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
