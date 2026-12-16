import {
  AntibodyError,
  canonicalJson,
  isSensitiveFlag,
  isSensitiveKey,
  parseEndpoint,
  REDACTED_VALUE,
  redactText,
  sha256Hex,
  type ChatMessage,
  type ChatRequest,
} from '@antibody/core'

export interface ValidatedEndpoint {
  url: URL
  local: boolean
}

/**
 * Single-endpoint policy check (architecture §2.5 / §5.1): the default is a
 * localhost endpoint; any non-localhost base URL must be explicitly confirmed
 * with `llm.endpoint_confirmed=true`, otherwise `E_ENDPOINT_INVALID`.
 * Embedded URL credentials are rejected so secrets never live in config.
 */
export function validateModelEndpoint(baseUrl: string, endpointConfirmed: boolean): ValidatedEndpoint {
  const parsed = parseEndpoint(baseUrl)
  if (!parsed) {
    throw new AntibodyError('E_ENDPOINT_INVALID', `invalid model endpoint base_url: ${baseUrl}`, {
      base_url: baseUrl,
    })
  }
  if (parsed.url.username !== '' || parsed.url.password !== '') {
    throw new AntibodyError(
      'E_ENDPOINT_INVALID',
      'model endpoint base_url must not embed credentials; use api_key_env instead',
      { base_url: baseUrl },
    )
  }
  if (!parsed.local && !endpointConfirmed) {
    throw new AntibodyError(
      'E_ENDPOINT_INVALID',
      `external model endpoint ${baseUrl} requires llm.endpoint_confirmed=true`,
      { base_url: baseUrl, endpoint_confirmed: endpointConfirmed },
    )
  }
  return parsed
}

const JSON_SENSITIVE_VALUE = /("([A-Za-z0-9_.-]+)"\s*:\s*)"((?:[^"\\]|\\.)*)"/g
const FLAG_ASSIGN = /(^|[\s;,"'(\[{])(--?[A-Za-z][A-Za-z0-9_-]*)=([^\s;,"')\]}]+)/g
const FLAG_VALUE = /(^|[\s;,"'(\[{])(--?[A-Za-z][A-Za-z0-9_-]*)([ \t]+)([^\s;,"')\]}]+)/g
const JSON_FLAG_VALUE = /(^|[\[,]\s*)"(--?[A-Za-z][A-Za-z0-9_-]*)"\s*,\s*"([^"]*)"/g

/**
 * Free-text redaction used at the outbound `llm/pre-request` boundary. This is
 * the second redaction layer after the Normalizer: it scrubs sensitive
 * `KEY=VALUE` pairs, JSON values under sensitive keys, and sensitive
 * `--flag=value` / `--flag value` tokens (including JSON argv arrays).
 */
export function redactOutboundText(text: string): string {
  if (text.length === 0) return text
  let out = redactText(text)
  out = out.replace(JSON_SENSITIVE_VALUE, (match, prefix: string, key: string) =>
    isSensitiveKey(key) ? `${prefix}"${REDACTED_VALUE}"` : match,
  )
  out = out.replace(FLAG_ASSIGN, (match, prefix: string, flag: string) =>
    isSensitiveFlag(flag) ? `${prefix}${flag}=${REDACTED_VALUE}` : match,
  )
  out = out.replace(JSON_FLAG_VALUE, (match, prefix: string, flag: string) =>
    isSensitiveFlag(flag) ? `${prefix}"${flag}", "${REDACTED_VALUE}"` : match,
  )
  out = out.replace(
    FLAG_VALUE,
    (match, prefix: string, flag: string, ws: string, value: string) => {
      if (!isSensitiveFlag(flag) || value.startsWith('-')) return match
      return `${prefix}${flag}${ws}${REDACTED_VALUE}`
    },
  )
  return out
}

function scrubSecretValues(text: string, secrets: readonly string[]): string {
  let out = text
  for (const secret of secrets) {
    if (typeof secret === 'string' && secret.length >= 3) {
      out = out.split(secret).join(REDACTED_VALUE)
    }
  }
  return out
}

/**
 * Clone a ChatRequest keeping only contract fields and scrubbing message
 * content / tool arguments / tool descriptions. Unknown or forbidden fields
 * (e.g. `apiKey`, `headers`) are dropped by reconstruction. Optional `secrets`
 * (e.g. the configured API key env value) are scrubbed verbatim as a last line
 * of defense so credentials never leave the process in a model request.
 */
export function redactChatRequest(request: ChatRequest, secrets: readonly string[] = []): ChatRequest {
  const clean = (text: string): string => scrubSecretValues(redactOutboundText(text), secrets)
  const messages: ChatMessage[] = request.messages.map((message) => {
    const out: ChatMessage = { role: message.role }
    if (message.content !== undefined) {
      out.content = message.content === null ? null : clean(message.content)
    }
    if (message.toolCalls !== undefined) {
      out.toolCalls = message.toolCalls.map((call) => ({
        id: call.id,
        name: call.name,
        arguments: clean(call.arguments),
      }))
    }
    if (message.toolCallId !== undefined) out.toolCallId = message.toolCallId
    if (message.name !== undefined) out.name = message.name
    return out
  })

  const out: ChatRequest = { model: request.model, messages }
  if (request.tools !== undefined) {
    out.tools = request.tools.map((tool) => ({
      name: tool.name,
      ...(tool.description !== undefined ? { description: clean(tool.description) } : {}),
      parameters: structuredClone(tool.parameters),
    }))
  }
  if (request.toolChoice !== undefined) out.toolChoice = request.toolChoice
  if (request.responseFormat !== undefined) out.responseFormat = { ...request.responseFormat }
  if (request.params !== undefined) {
    out.params = {
      ...(request.params.temperature !== undefined ? { temperature: request.params.temperature } : {}),
      ...(request.params.maxTokens !== undefined ? { maxTokens: request.params.maxTokens } : {}),
    }
  }
  if (request.metadata !== undefined) out.metadata = { ...request.metadata }
  return out
}

/**
 * Canonical request view for cassette `request_hash` (architecture §5.1):
 * model + messages + tools + params + prompt_version + tools_version.
 * `undefined` fields are omitted by canonicalJson; arrays keep order.
 */
export function canonicalRequestForHash(request: ChatRequest): Record<string, unknown> {
  return {
    model: request.model,
    messages: request.messages.map((message) => {
      const out: Record<string, unknown> = { role: message.role }
      if (message.content !== undefined) out.content = message.content
      if (message.toolCalls !== undefined && message.toolCalls.length > 0) {
        out.toolCalls = message.toolCalls.map((call) => ({
          id: call.id,
          name: call.name,
          arguments: call.arguments,
        }))
      }
      if (message.toolCallId !== undefined) out.toolCallId = message.toolCallId
      if (message.name !== undefined) out.name = message.name
      return out
    }),
    tools: request.tools ?? [],
    params: request.params ?? {},
    prompt_version: request.metadata?.promptVersion ?? null,
    tools_version: request.metadata?.toolsVersion ?? null,
  }
}

export function computeRequestHash(request: ChatRequest): string {
  return sha256Hex(canonicalJson(canonicalRequestForHash(request)))
}
