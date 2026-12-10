import { expect, test } from 'bun:test'
import { scriptString } from './logout'

test('a script string cannot end its script, and reads back as the value it was given', () => {
  const value = 'https://rp.example/x?a=</script><script>alert(1)</script><!--&b=\u2028\u2029'
  const literal = scriptString(value)
  expect(literal).not.toMatch(/[<>&\u2028\u2029]/)
  expect(JSON.parse(literal)).toBe(value)
})
