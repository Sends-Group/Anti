import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'

export interface MockRequest {
  method: string
  url: string
  headers: Record<string, string | string[] | undefined>
  body: string
  json(): any
}

export interface MockServer {
  /** `http://127.0.0.1:<port>/v1` (OpenAI-compatible base URL). */
  baseUrl: string
  origin: string
  requests: MockRequest[]
  close(): Promise<void>
}

export type MockHandler = (
  request: MockRequest,
  response: ServerResponse,
  index: number,
) => void | Promise<void>

/** Loopback-only mock HTTP server for offline adapter tests (never external). */
export async function startMockServer(handler: MockHandler): Promise<MockServer> {
  const requests: MockRequest[] = []
  const sockets = new Set<Socket>()
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    const body = Buffer.concat(chunks).toString('utf8')
    const mockRequest: MockRequest = {
      method: req.method ?? '',
      url: req.url ?? '',
      headers: req.headers,
      body,
      json: () => JSON.parse(body),
    }
    const index = requests.length
    requests.push(mockRequest)
    try {
      await handler(mockRequest, res, index)
    } catch (error) {
      if (!res.headersSent) res.statusCode = 500
      if (!res.destroyed) res.end(String(error))
    }
  })
  server.on('connection', (socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  const address = server.address() as AddressInfo
  const origin = `http://127.0.0.1:${address.port}`
  return {
    baseUrl: `${origin}/v1`,
    origin,
    requests,
    async close() {
      for (const socket of sockets) socket.destroy()
      await new Promise<void>((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()))
      })
    },
  }
}

export function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status
  res.setHeader('content-type', 'application/json')
  res.end(JSON.stringify(body))
}

export interface ChatCompletionOverrides {
  content?: string | null
  toolCalls?: Array<{ id?: string; name: string; arguments: string | Record<string, unknown> }>
  finishReason?: string | null
  usage?: Record<string, number>
}

export function chatCompletion(overrides: ChatCompletionOverrides = {}): Record<string, unknown> {
  const message: Record<string, unknown> = { role: 'assistant' }
  if (overrides.content !== undefined) message.content = overrides.content
  if (overrides.toolCalls !== undefined) {
    message.tool_calls = overrides.toolCalls.map((call, index) => ({
      id: call.id ?? `call_${index + 1}`,
      type: 'function',
      function: {
        name: call.name,
        arguments:
          typeof call.arguments === 'string' ? call.arguments : JSON.stringify(call.arguments),
      },
    }))
  }
  return {
    id: 'chatcmpl-test',
    object: 'chat.completion',
    model: 'test-model',
    choices: [
      {
        index: 0,
        message,
        finish_reason:
          overrides.finishReason ?? (overrides.toolCalls?.length ? 'tool_calls' : 'stop'),
      },
    ],
    ...(overrides.usage ? { usage: overrides.usage } : {}),
  }
}

export function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}
