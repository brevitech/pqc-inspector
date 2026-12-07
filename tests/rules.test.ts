import { describe, expect, it } from 'vitest'
import vectors from '../shared/rules/test-vectors.json'
import { scanText } from '../src/lib/scanner'
import { ruleset } from '../src/lib/rules'

describe('shared rule test vectors', () => {
  for (const v of vectors.vectors) {
    it(v.text, () => {
      const ids = new Set(scanText({ path: 'v.txt', text: v.text }).map((f) => f.ruleId))
      for (const e of v.expect) expect(ids, `expected ${e}`).toContain(e)
      for (const r of v.reject) expect(ids, `rejected ${r}`).not.toContain(r)
    })
  }
})

describe('ruleset integrity', () => {
  it('has unique ids and required fields', () => {
    const ids = ruleset.rules.map((r) => r.id)
    expect(new Set(ids).size).toBe(ids.length)
    for (const r of ruleset.rules) {
      expect(r.patterns.length).toBeGreaterThan(0)
      expect(r.description && r.recommendation).toBeTruthy()
      expect(Object.keys(ruleset.quantumClasses)).toContain(r.quantum)
    }
  })
})
