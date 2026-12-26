export const json = (value: unknown) => JSON.stringify(value)

export const parse = <T>(text: string) => JSON.parse(text) as T
