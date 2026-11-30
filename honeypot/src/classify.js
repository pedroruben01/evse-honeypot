'use strict';

// Lightweight tagging at the sensor. These tags are hints for the analyst and
// for the bridge (which maps them to severities and MISP tags); detection by
// the IDS is independent and runs on the raw traffic.

const CONTENT_RULES = [
  [
    'sqli',
    /\bunion\b[\s\S]{0,40}\bselect\b|['"`]\s*(?:or|and)\s+['"`]?\w*['"`]?\s*(?:=|like\b)|\bor\s+\d+\s*=\s*\d+|information_schema|\bsleep\s*\(\s*\d|\bbenchmark\s*\(|\bwaitfor\s+delay\b|;\s*(?:drop|truncate|insert|update|delete)\s/i,
  ],
  [
    'xss',
    /<\s*script\b|javascript\s*:|\bon(?:error|load|mouseover|focus|click)\s*=|<\s*(?:svg|img|iframe|body)\b[^>]*\bon\w+\s*=|document\.cookie/i,
  ],
  [
    'path-traversal',
    /\.\.[/\\]|%2e%2e(?:%2f|%5c|\/|\\)|\.\.%2f|\.\.%5c|\/etc\/(?:passwd|shadow)|win\.ini|boot\.ini/i,
  ],
  ['command-injection', /(?:[;|`&]|\$\()\s*(?:cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|powershell|ping)\b/i],
  ['log4shell', /\$\{\s*(?:jndi|\$\{[^}]{0,20}\}[^}]{0,20}ndi)\s*:|jndi:(?:ldap|rmi|dns)s?:/i],
];

const PATH_RULES = [
  [
    'sensitive-file',
    /(?:^|\/)\.env(?:[./]|$)|\/\.git(?:\/|$)|\/\.svn(?:\/|$)|\/\.aws\/|\/\.ssh\/|\/wp-(?:login|admin|config)|\/phpmyadmin|\/pma\/|\/server-status|\/actuator(?:\/|$)|\/config\.(?:json|php|ya?ml)$|\.(?:sql|bak|old|swp)$|\/backup/i,
  ],
  ['csms-probe', /^\/steve(?:\/|$)|^\/ocpp(?:\/|$)|^\/websocket(?:\/|$)/i],
];

const SCANNER_UA =
  /sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|wpscan|feroxbuster|ffuf|httpx|acunetix|nessus|openvas|censys|shodan|expanse|internet-measurement/i;
const SCRIPTED_UA = /^(?:curl|wget|python-requests|python-urllib|python-httpx|go-http-client|java\/|okhttp|libwww-perl|axios|node-fetch|undici)/i;

function safeDecode(value) {
  let out = String(value || '');
  // Decode twice to catch double-encoded payloads; stop on malformed input.
  for (let i = 0; i < 2; i += 1) {
    try {
      const next = decodeURIComponent(out.replace(/\+/g, ' '));
      if (next === out) break;
      out = next;
    } catch {
      break;
    }
  }
  return out;
}

function classifyText(text) {
  const tags = [];
  const decoded = safeDecode(text);
  for (const [tag, re] of CONTENT_RULES) {
    if (re.test(text) || re.test(decoded)) tags.push(tag);
  }
  return tags;
}

function classifyHttp({ path = '', query = '', body = '', ua = '' }) {
  const tags = new Set(classifyText(`${path}?${query}\n${body}`));
  const decodedPath = safeDecode(path);
  for (const [tag, re] of PATH_RULES) {
    if (re.test(path) || re.test(decodedPath)) tags.add(tag);
  }
  if (!ua) tags.add('no-user-agent');
  else if (SCANNER_UA.test(ua)) tags.add('scanner');
  else if (SCRIPTED_UA.test(ua)) tags.add('scripted-client');
  return [...tags];
}

module.exports = { classifyHttp, classifyText, safeDecode };
