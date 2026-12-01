import { managementFetch } from './connection'

export type Settings = {
  capture_enabled: boolean
  capture_cli_managed: boolean
  ca_available: boolean
  max_records: number
  body_limit_bytes: number
  db_bytes: number
}

export type Target = { id: number; suffix: string; created_at_ms: number; cli_managed: boolean; enabled: boolean }

export type RecentProxyRequest = {
  id: number
  started_at_ms: number
  client_ip: string
  method: string
  url: string
  host: string
}

export type RecordSummary = {
  id: string
  started_at_ms: number
  completed_at_ms: number | null
  client_ip: string
  client_port: number
  proxy_username: string
  authority: string
  host: string
  path: string
  query: string | null
  method: string
  status: number | null
  duration_ms: number | null
  capture_state: string
}

export type RecordDetail = RecordSummary & {
  stub?: StubTrace | null
  request_version: string
  request_headers: [string, string][]
  request_body: string
  request_body_bytes: number
  request_body_truncated: boolean
  request_body_note: string | null
  request_body_image: string | null
  response_version: string | null
  response_headers: [string, string][]
  response_body: string
  response_body_bytes: number
  response_body_truncated: boolean
  response_body_note: string | null
  response_body_image: string | null
  error: string | null
}

export type RecordPage = { records: RecordSummary[]; next_before: number | null; total: number }
export type PathGroup = { path: string; count: number; last_seen_ms: number }
export type HostGroup = { host: string; count: number; last_seen_ms: number; paths: PathGroup[] }
export type TlsErrorGroup = { authority: string; client_ip: string; count: number; last_seen_ms: number }

export class ApiError extends Error {
  constructor(message: string, public readonly status: number) {
    super(message)
  }
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await managementFetch(`/mitm/api${path}`, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...init?.headers },
  })
  if (!response.ok) {
    const payload = await response.json().catch(() => ({ error: response.statusText }))
    throw new ApiError(payload.error || response.statusText, response.status)
  }
  if (response.status === 204) return undefined as T
  return response.json() as Promise<T>
}

export function fullUrl(record: Pick<RecordSummary, 'authority' | 'path' | 'query'>): string {
  return `https://${record.authority}${record.path}${record.query ? `?${record.query}` : ''}`
}

export type HeaderEdit = { enabled: boolean; op: 'add' | 'set' | 'remove'; note: string; name: string; value: string }
export type BodyEdit = { enabled: boolean; op: 'replace' | 'insert_before' | 'insert_after' | 'prepend' | 'append'; find: string; value: string; all: boolean }
export type StubMode = 'response' | 'upstream' | 'headers'
export type StubMatchType = 'exact' | 'regex'
export type StubRule = {
  id: string; note: string; enabled: boolean; mode: StubMode
  match_type: StubMatchType; authority: string; path: string; url_pattern: string
  body: string; status: number | null; upstream: string | null
  request_headers: HeaderEdit[]; response_headers: HeaderEdit[]
  response_body_edits?: BodyEdit[]
}
export type FileStubRule = {
  id: string; authority: string; path: string; mode: Exclude<StubMode, 'headers'>
  status: number | null; body: string | null; upstream: Record<string, unknown> | null; headers: [string, string][]
}
export type StubRules = { file: FileStubRule[]; ui: StubRule[] }
export type StubVerdict = 'response' | 'headers' | 'shadowed' | 'unmatched' | 'disabled'
// `by` is the id of the rule that already decided the response (only for 'shadowed').
export type StubRuleVerdict = { id: string; verdict: StubVerdict; matched: boolean; by: string | null }
export type StubMatchResult = { authority: string; path: string; url: string; decided_by: string | null; verdicts: StubRuleVerdict[] }
export type StubTrace = {
  // Records captured before match_type existed may still carry the legacy 'mod_header' mode.
  source: 'file' | 'ui'; mode: StubMode | 'mod_header'; rule_id: string; rule_ids?: string[]; upstream: string | null
  request_headers: HeaderEdit[]; response_headers: HeaderEdit[]
  response_body_edits?: BodyEdit[]
}
