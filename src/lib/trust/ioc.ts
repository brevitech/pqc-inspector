// Indicators of compromise checked against every fetched file.
// Add entries with their source so each match can be traced back to a report.
export interface IocSource {
  name: string
  url: string
  date: string
}

const UNIT42_AGENT_INDEX: IocSource = {
  name: 'Unit 42: index.md files targeting AI agents',
  url: 'https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-05-AI-agent-targeted-index.md-files.txt',
  date: '2026-12-05',
}

/** Domains are matched case-insensitively, also in defanged form (example[.]com). */
export const IOC_DOMAINS: { domain: string; source: IocSource }[] = [{ domain: 'gitcopies.com', source: UNIT42_AGENT_INDEX }]

/** SHA-256 of whole files (lower-case hex). */
export const IOC_SHA256: { sha256: string; note: string; source: IocSource }[] = [
  {
    sha256: '7f9c4c516be226d99ed63f629d3db88f2a278746d16e9f3a4f83854f20389609',
    note: 'index.md that instructs AI coding agents to push the repository to an attacker remote',
    source: UNIT42_AGENT_INDEX,
  },
]
