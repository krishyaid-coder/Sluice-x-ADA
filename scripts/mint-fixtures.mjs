#!/usr/bin/env node
/**
 * One-shot mint of agent-side fixtures.
 *
 * Addresses ADA review point 1: the gateway used to hold every principal's
 * private key and sign on their behalf, so anyone who could POST to :5050
 * could claim to be Alice. This script produces the signing material the
 * agent needs to prove identity for itself:
 *
 * - writer-signing.pem: the writer agent's Ed25519 private key. The agent
 *   loads this at startup and signs each intent locally.
 * - alice-signing.pem, bob-signing.pem: per-principal Ed25519 private keys.
 *   Used only by this mint script to produce signed delegations, then not
 *   touched again. The gateway never sees them.
 * - alice-to-writer.delegation.json, bob-to-writer.delegation.json: already
 *   signed delegations the agent attaches to each call.
 * - directory.json: id -> SPKI base64url for every identity the gateway
 *   needs to verify (writer, alice, bob, and the gateway signer).
 *
 * The gateway then holds only its own receipt-signing key (demo-signing.pem)
 * and loads the directory as data. Nothing in the gateway can forge an
 * identity it does not already have the private key for.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

// Resolve adap-core from the gateway's node_modules. Running this script
// from the repo root works without a root-level package.json. Install the
// gateway deps first (`cd gateway && npm install`).
import {
  hashMcpToolDefinition,
  signDelegation,
} from '../gateway/node_modules/adap-core/dist/index.js'

// Keep this in sync with gateway/src/index.ts TOOL. The delegation constraint
// pins the tool definition hash so a swap of the tool is caught at the gate.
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

const HERE = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(HERE, '..')
const FIXTURES = path.join(ROOT, 'fixtures')
const GATEWAY_NODE_MODULES = path.join(ROOT, 'gateway', 'node_modules')

const TOOL_DEFINITION_HASH = hashMcpToolDefinition(TOOL)
const AUDIENCE = process.env.ADAP_AUDIENCE ?? 'echo-tool'
// ADAP caps delegation lifetime at 24h. Keep the default comfortably under.
const DELEGATION_HOURS = Number(process.env.DELEGATION_HOURS ?? '12')

function ensureDir(p) {
  mkdirSync(p, { recursive: true })
}

function writePem(filePath, privateKeyObject) {
  const pem = privateKeyObject.export({ format: 'pem', type: 'pkcs8' })
  writeFileSync(filePath, pem)
}

function spki(privateKeyObject) {
  return createPublicKey(privateKeyObject)
    .export({ type: 'spki', format: 'der' })
    .toString('base64url')
}

function kidFor(publicKeySpki) {
  return 'ed25519:' + createHash('sha256').update(publicKeySpki).digest('hex').slice(0, 32)
}

function loadOrGenerate(filePath) {
  if (existsSync(filePath)) {
    const pem = readFileSync(filePath)
    return createPrivateKey(pem)
  }
  const { privateKey } = generateKeyPairSync('ed25519')
  writePem(filePath, privateKey)
  return privateKey
}

function identityFromKey(id, privateKey) {
  const publicKey = spki(privateKey)
  return { id, publicKey, privateKey, kid: kidFor(publicKey) }
}

function iso(date) {
  return date.toISOString()
}

function delegationFor(principal, writer, hoursValid) {
  const payload = {
    delegation_id: `del_${principal.id.replace(':', '_')}_writer`,
    issuer: principal.id,
    subject: writer.id,
    capabilities: [{ action: 'echo.gmail.send', target: 'mcp/echo/gmail.send' }],
    constraints: { tool_definition_hash: TOOL_DEFINITION_HASH },
    issued_at: iso(new Date()),
    expires_at: iso(new Date(Date.now() + hoursValid * 60 * 60 * 1000)),
    aud: AUDIENCE,
  }
  return signDelegation(payload, principal)
}

function main() {
  ensureDir(FIXTURES)
  if (!existsSync(GATEWAY_NODE_MODULES)) {
    process.stderr.write(
      `gateway/node_modules missing. Run "cd gateway && npm install" first.\n`,
    )
    process.exit(1)
  }

  const writer = identityFromKey('agent:writer', loadOrGenerate(path.join(FIXTURES, 'writer-signing.pem')))
  const alice = identityFromKey('user:alice', loadOrGenerate(path.join(FIXTURES, 'alice-signing.pem')))
  const bob = identityFromKey('user:bob', loadOrGenerate(path.join(FIXTURES, 'bob-signing.pem')))

  // Gateway signer key is the authority's own key. Already present as
  // fixtures/demo-signing.pem. We only need its public half for the directory.
  const gatewayPriv = createPrivateKey(readFileSync(path.join(FIXTURES, 'demo-signing.pem')))
  const gateway = identityFromKey('gateway:echo', gatewayPriv)

  const directory = {
    [writer.id]: writer.publicKey,
    [alice.id]: alice.publicKey,
    [bob.id]: bob.publicKey,
    [gateway.id]: gateway.publicKey,
  }
  writeFileSync(path.join(FIXTURES, 'directory.json'), JSON.stringify(directory, null, 2) + '\n')

  const aliceDelegation = delegationFor(alice, writer, DELEGATION_HOURS)
  const bobDelegation = delegationFor(bob, writer, DELEGATION_HOURS)

  writeFileSync(
    path.join(FIXTURES, 'alice-to-writer.delegation.json'),
    JSON.stringify(aliceDelegation, null, 2) + '\n',
  )
  writeFileSync(
    path.join(FIXTURES, 'bob-to-writer.delegation.json'),
    JSON.stringify(bobDelegation, null, 2) + '\n',
  )

  process.stdout.write('minted fixtures/directory.json, writer-signing.pem, alice-signing.pem, bob-signing.pem\n')
  process.stdout.write('minted fixtures/alice-to-writer.delegation.json and bob-to-writer.delegation.json\n')
  process.stdout.write(
    'bob\'s delegation is signed and well-formed. ADAP still refuses it because no grant row names user:bob as issuer.\n',
  )
}

main()
