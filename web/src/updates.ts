import { useEffect, useState } from 'react'
import { revisions } from './model'

// EventSource cannot set Authorization. Keep credentials out of the URL.
export function useUpdates(auth: string, refresh: () => Promise<void>, enabled: boolean) {
  const [live, setLive] = useState(false)
  useEffect(() => {
    if (!enabled) return
    const stop = new AbortController()
    let connected = false
    let retry: number
    const poll = window.setInterval(() => {
      if (!connected) void refresh()
    }, 5000)
    async function listen() {
      try {
        const response = await fetch('/api/updates', {
          headers: { Authorization: auth, Accept: 'text/event-stream' },
          signal: stop.signal,
          credentials: 'omit',
          cache: 'no-store',
        })
        if (!response.ok || !response.body) return
        const reader = response.body.pipeThrough(new TextDecoderStream()).getReader()
        let buffer = ''
        while (!stop.signal.aborted) {
          const { done, value } = await reader.read()
          if (done) return
          const { pending, values } = revisions(buffer + value)
          buffer = pending
          if (values.length) {
            connected = true
            setLive(true)
            await refresh()
          }
        }
      } catch {
        // The polling fallback will surface API errors.
      } finally {
        if (!stop.signal.aborted) {
          connected = false
          setLive(false)
          retry = window.setTimeout(listen, 15000)
        }
      }
    }
    void listen()
    return () => {
      stop.abort()
      clearTimeout(retry)
      clearInterval(poll)
    }
  }, [auth, refresh, enabled])
  return live
}
