export type Classification = 'Safe' | 'Suspicious' | 'Malicious' | 'Unknown'
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type Confidence = 'low' | 'medium' | 'high'
export type ScanType = 'url' | 'message'

export interface Indicator {
  id: string
  title: string
  description: string
  severity: Severity
  source: 'heuristic' | 'intel' | 'network'
  evidence: string
  weight: number
}

export interface IntelResult {
  provider: string
  status: 'match' | 'no_match' | 'not_configured' | 'unavailable' | 'error' | 'rate_limited'
  detail: string
  severity: Severity
  evidence: string
  http_status: number | null
  checked: boolean
  cached: boolean
  target: string
}

export interface NetworkHop {
  url: string
  status: number | null
  location: string
  server: string
  content_type: string
  hsts: boolean
}

export interface TlsInfo {
  valid: boolean
  issuer?: string
  subject_cn?: string
  not_before?: string
  not_after?: string
  days_remaining?: number | null
  san_count?: number
  error?: string
}

export interface RdapInfo {
  domain: string
  registered_at?: string | null
  age_days?: number | null
  registrar?: string | null
}

export interface NetworkResult {
  status: 'ok' | 'blocked' | 'unavailable' | 'disabled' | 'skipped'
  detail: string
  initial_url: string
  final_url: string
  hops: NetworkHop[]
  resolved_ips: string[]
  redirect_count: number
  final_scheme: string
  hsts: boolean
  tls_valid: boolean | null
  tls_info?: TlsInfo | null
  rdap_info?: RdapInfo | null
}

export interface ParsedTarget {
  raw: string
  url: string
  scheme: string
  host: string
  host_ascii: string
  port: number | null
  path: string
  query: string
  fragment: string
  subdomain: string
  registrable_domain: string
  suffix: string
  is_ip: boolean
  ip_address: string
  is_shortener: boolean
  non_ascii_host: boolean
  userinfo: string
  valid: boolean
  error: string
}

export interface LinkFinding {
  url: string
  domain: string
  host: string
  indicators: Indicator[]
}

export interface EmailHeadersSummary {
  detected: boolean
  from_domain: string | null
  reply_to_domain: string | null
  return_path_domain: string | null
  spf: 'pass' | 'fail' | 'unknown'
  dkim: 'pass' | 'fail' | 'unknown'
  dmarc: 'pass' | 'fail' | 'unknown'
  subject: string | null
}

export interface MessageHighlight {
  start: number
  end: number
  category: string
  severity: Severity
  label: string
}

export interface Report {
  id: string
  report_version: string
  scan_type: ScanType
  input_value: string
  input_preview: string
  input_hash: string
  created_at: string
  disclaimer: string
  classification: Classification
  risk_score: number
  confidence: Confidence
  checks_performed: string[]
  checks_unavailable: string[]
  threat_intel_confirmed: boolean
  indicators: Indicator[]
  threat_intel: IntelResult[]
  network: NetworkResult | null
  target: ParsedTarget | null
  message: {
    length: number
    extracted_urls: string[]
    link_findings: LinkFinding[]
    email_headers?: EmailHeadersSummary | null
    highlights?: MessageHighlight[]
  } | null
  link_findings: LinkFinding[]
  recommendations: string[]
  explanation: string
}

export interface ScanResponse {
  report: Report
  saved: boolean
}

export interface BatchScanResponse {
  results: ScanResponse[]
  total: number
}

export interface HistoryItem {
  id: string
  scan_type: ScanType
  classification: Classification
  risk_score: number
  confidence: Confidence
  input_preview: string
  domain: string | null
  has_raw_content: boolean
  created_at: string
}

export interface HistoryList {
  items: HistoryItem[]
  total: number
  limit: number
  offset: number
}

export interface HistoryDetail extends HistoryItem {
  report: Report
  raw_content: string | null
}

export interface Stats {
  total: number
  by_classification: Record<Classification, number>
  generated_at: string
}

export interface ProviderStatus {
  id: string
  name: string
  configured: boolean
  note: string
}

export interface PlatformStatus {
  version: string
  environment: string
  providers: ProviderStatus[]
  features: {
    network_checks: boolean
    store_raw_content: boolean
    rate_limit_per_minute: number
    max_url_length: number
    max_message_length: number
  }
  classification_model: {
    levels: Classification[]
    malicious_threshold: number
    suspicious_threshold: number
  }
}
