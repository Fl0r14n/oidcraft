export const ELAPSED = Symbol('elapsed')

/** The task's answer, or `ELAPSED` once `ms` have passed; the task itself goes on. */
export const answeredWithin = async <T>(ms: number, task: Promise<T>) => {
  let timer: ReturnType<typeof setTimeout> | undefined
  const elapsed = new Promise<typeof ELAPSED>(resolve => {
    timer = setTimeout(() => resolve(ELAPSED), ms)
  })
  try {
    return await Promise.race([task, elapsed])
  } finally {
    clearTimeout(timer)
  }
}
