const KEEP_HEADERS = new Set([
  'from',
  'reply-to',
  'return-path',
  'authentication-results',
  'received-spf',
  'subject',
])

export function parseEmlContent(raw: string): string {
  const normalized = raw.replace(/\r\n/g, '\n')
  const splitIdx = normalized.indexOf('\n\n')
  if (splitIdx === -1) return raw.slice(0, 20000)

  const headerBlock = normalized.slice(0, splitIdx)
  let bodyBlock = normalized.slice(splitIdx + 2)

  // Unfold RFC 5322 folded header lines
  const unfolded = headerBlock.replace(/\n[ \t]+/g, ' ')
  const extractedHeaders: string[] = []
  for (const line of unfolded.split('\n')) {
    const colon = line.indexOf(':')
    if (colon <= 0) continue
    const name = line.slice(0, colon).trim().toLowerCase()
    if (KEEP_HEADERS.has(name)) {
      extractedHeaders.push(line.trim())
    }
  }

  // If multipart, extract first text/plain or strip HTML tags from text/html
  const plainMatch = bodyBlock.match(/Content-Type:\s*text\/plain[^\n]*\n(?:[^\n]*\n)*?\n([\s\S]*?)(?:\n--[A-Za-z0-9'()+_,-./:=? ]+|$)/i)
  if (plainMatch?.[1]) {
    bodyBlock = plainMatch[1]
  } else if (/<html|<body|<a\s/i.test(bodyBlock)) {
    bodyBlock = bodyBlock
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<a\s[^>]*href=["']([^"']+)["'][^>]*>(.*?)<\/a>/gi, '$2 ($1)')
      .replace(/<[^>]+>/g, ' ')
      .replace(/\s+/g, ' ')
  }

  const combined = [...extractedHeaders, '', bodyBlock.trim()].join('\n').trim()
  return combined.slice(0, 20000)
}
