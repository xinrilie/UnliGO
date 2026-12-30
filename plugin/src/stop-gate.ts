export type StopSnapshot = {
  stopped: boolean
  generation: number
  epoch: number
}

export type SharedStopState = {
  stopped: boolean
  generation: number
  epoch: number
  seq: number
  appliedSeq: number
  instanceId: string
  retiredInstances: Set<string>
  onStop: Set<() => void>
}

const SHARED_STOP_KEY = Symbol.for("opencode.infinite.stopState")
export function sharedStopState(): SharedStopState {
  const g = globalThis as Record<symbol, SharedStopState | undefined>
  if (!g[SHARED_STOP_KEY]) {
    g[SHARED_STOP_KEY] = {
      stopped: false,
      generation: 0,
      epoch: 0,
      seq: 0,
      appliedSeq: 0,
      instanceId: "",
      retiredInstances: new Set<string>(),
      onStop: new Set<() => void>(),
    }
  }
  return g[SHARED_STOP_KEY]!
}

export function stopObservationSeq(): number {
  const state = sharedStopState()
  state.seq += 1
  return state.seq
}

/**
 * Merges a sidecar Stop observation into the shared gate. Status reads take their ticket before
 * the request and Stop replies take a fresh one at response time, so an older status poll cannot
 * clear or relatch over a Stop that landed after it was sent. A different `instanceId` means the
 * sidecar process restarted with its generation back at zero, so the shared gate resets to that
 * process's real state instead of treating it as a stale reply from the old one.
 */
export function observeStop(
  stopped: boolean,
  generation: number | undefined,
  seq: number,
  instanceId?: string,
): boolean {
  const state = sharedStopState()
  const incoming = typeof instanceId === "string" ? instanceId : ""
  // A retired process never comes back; any late reply carrying its id is stale even if it was
  // issued after the reply that retired it.
  if (incoming && state.retiredInstances.has(incoming)) return state.stopped
  if (seq <= state.appliedSeq) return state.stopped
  const switching = incoming.length > 0 && incoming !== state.instanceId
  if (switching) {
    if (state.instanceId) state.retiredInstances.add(state.instanceId)
    state.instanceId = incoming
    state.stopped = false
    state.generation = 0
    state.epoch += 1
    // The new process starts its sequence world over; the old appliedSeq must not reject its
    // first reply.
    state.appliedSeq = seq
  }
  const validGeneration =
    typeof generation === "number" && Number.isFinite(generation) ? generation : undefined
  // A clear must prove it comes after the latch we hold by carrying a generation at least as
  // new. A reply missing the generation (or carrying an older one) cannot clear a Stop latch.
  if (!switching && !stopped && state.stopped && (validGeneration === undefined || validGeneration < state.generation)) {
    state.appliedSeq = seq
    return state.stopped
  }
  const nextGeneration =
    validGeneration !== undefined && validGeneration > state.generation
      ? validGeneration
      : state.generation
  state.appliedSeq = seq
  const changed = state.stopped !== stopped || state.generation !== nextGeneration
  if (!changed) return state.stopped
  state.stopped = stopped
  state.generation = nextGeneration
  state.epoch += 1
  if (stopped) {
    for (const listener of state.onStop) {
      try {
        listener()
      } catch {
        // a disposed instance's listener must not block the others
      }
    }
  }
  return state.stopped
}

export function stopSnapshot(): StopSnapshot {
  const state = sharedStopState()
  return { stopped: state.stopped, generation: state.generation, epoch: state.epoch }
}

export function stopSnapshotValid(snapshot: StopSnapshot): boolean {
  const state = sharedStopState()
  return !state.stopped && state.epoch === snapshot.epoch && state.generation === snapshot.generation
}

export function stopRequested(snapshot?: StopSnapshot): boolean {
  const state = sharedStopState()
  if (state.stopped) return true
  if (!snapshot) return false
  return state.epoch !== snapshot.epoch || state.generation !== snapshot.generation
}
