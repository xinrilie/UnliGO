import { beforeEach, describe, expect, test } from "bun:test"
import {
  observeStop,
  sharedStopState,
  stopObservationSeq,
  stopRequested,
  stopSnapshot,
  stopSnapshotValid,
} from "../src/stop-gate"

const STOP_KEY = Symbol.for("opencode.infinite.stopState")

beforeEach(() => {
  delete (globalThis as Record<symbol, unknown>)[STOP_KEY]
})

describe("plugin stop gate", () => {
  test("latches on Stop and refuses clears with missing or older generations", () => {
    const first = stopObservationSeq()
    expect(observeStop(true, 3, first, "inst-a")).toBe(true)
    const stoppedSnap = stopSnapshot()
    expect(stoppedSnap.stopped).toBe(true)
    expect(stopRequested(stoppedSnap)).toBe(true)
    expect(stopSnapshotValid(stoppedSnap)).toBe(false)

    // A status reply that lost the Stop generation cannot clear the latch, even with a newer
    // sequence ticket.
    expect(observeStop(false, undefined, stopObservationSeq(), "inst-a")).toBe(true)
    expect(observeStop(false, Number.NaN, stopObservationSeq(), "inst-a")).toBe(true)
    expect(observeStop(false, 2, stopObservationSeq(), "inst-a")).toBe(true)
    expect(sharedStopState().stopped).toBe(true)
    expect(sharedStopState().generation).toBe(3)

    const laterSeq = stopObservationSeq()
    // A stale ticket carrying the right generation still cannot clear a newer observation.
    expect(observeStop(false, 3, laterSeq - 1, "inst-a")).toBe(true)
    expect(observeStop(false, 3, laterSeq, "inst-a")).toBe(false)

    const cleared = stopSnapshot()
    expect(cleared.stopped).toBe(false)
    expect(stopSnapshotValid(cleared)).toBe(true)
    // Work that captured a snapshot before the Stop stays invalid after an explicit clear.
    expect(stopRequested(stoppedSnap)).toBe(true)
    expect(stopRequested(cleared)).toBe(false)
  })

  test("an older status poll cannot re-latch or clear over a newer Stop reply", () => {
    const pollSeq = stopObservationSeq()
    const stopSeq = stopObservationSeq()
    expect(observeStop(true, 1, stopSeq, "inst-a")).toBe(true)
    // The in-flight poll was sent before the Stop reply and its clear answer arrives late.
    expect(observeStop(false, 1, pollSeq, "inst-a")).toBe(true)
    expect(sharedStopState().generation).toBe(1)
    expect(sharedStopState().stopped).toBe(true)
  })

  test("onStop listeners fire once per latch and one throwing listener cannot block others", () => {
    const state = sharedStopState()
    let calls = 0
    state.onStop.add(() => {
      throw new Error("disposed instance")
    })
    state.onStop.add(() => {
      calls += 1
    })
    expect(observeStop(true, 1, stopObservationSeq(), "inst-a")).toBe(true)
    expect(calls).toBe(1)
    expect(observeStop(true, 1, stopObservationSeq(), "inst-a")).toBe(true)
    expect(calls).toBe(1)
    expect(observeStop(false, 1, stopObservationSeq(), "inst-a")).toBe(false)
    expect(observeStop(true, 2, stopObservationSeq(), "inst-a")).toBe(true)
    expect(calls).toBe(2)
  })

  test("a restarted sidecar resets the shared gate and retires the old instance", () => {
    expect(observeStop(true, 4, stopObservationSeq(), "inst-a")).toBe(true)
    const oldSnap = stopSnapshot()
    expect(oldSnap.stopped).toBe(true)

    // The new process starts its own generation at zero.
    expect(observeStop(false, 0, stopObservationSeq(), "inst-b")).toBe(false)
    expect(sharedStopState().instanceId).toBe("inst-b")
    expect(sharedStopState().generation).toBe(0)
    expect(sharedStopState().retiredInstances.has("inst-a")).toBe(true)
    // The old instance is retired even when a late reply has a high generation or newer ticket.
    expect(stopRequested(oldSnap)).toBe(true)

    expect(observeStop(true, 9, stopObservationSeq(), "inst-a")).toBe(false)
    expect(sharedStopState().stopped).toBe(false)
    expect(sharedStopState().generation).toBe(0)

    // A Stop from the current process latches at its reset generation.
    expect(observeStop(true, 0, stopObservationSeq(), "inst-b")).toBe(true)
    expect(sharedStopState().stopped).toBe(true)
    expect(sharedStopState().generation).toBe(0)
    expect(sharedStopState().instanceId).toBe("inst-b")
  })
})
