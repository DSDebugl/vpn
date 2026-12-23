import Foundation

struct OptimizationCheckpointWriteError: LocalizedError {
    let underlying: Error
    var errorDescription: String? { let text: LocalizedText = "无法保存优选进度：\(underlying.localizedDescription)"; return text.localized() }
}

/// Serializes probe callbacks and commits each completed measurement before starting another.
actor OptimizationJournal {
    private var value: OptimizationCheckpoint
    private let store: any OptimizationCheckpointStoring
    init(_ value: OptimizationCheckpoint, store: any OptimizationCheckpointStoring) { self.value = value; self.store = store }
    func snapshot() -> OptimizationCheckpoint { value }
    private func save() throws {
        do { try store.save(value) } catch { throw OptimizationCheckpointWriteError(underlying: error) }
    }
    func publish(_ update: PreparationUpdate, to progress: @Sendable (PreparationUpdate) async -> Void) async {
        if case .progress(let next) = update {
            var saved = next
            saved.steps = next.steps ?? value.progress.steps
            let clampedNext = next.fraction.isFinite ? min(1.0, max(0.0, next.fraction)) : value.progress.fraction
            saved.fraction = min(1.0, max(value.progress.fraction, clampedNext))
            value.progress = saved
            // Progress is saved before the next request as well as after each completed sample.
            // Measurement commits below propagate I/O errors; UI-only progress is best effort.
            do { try store.save(value) }
            catch { Diagnostics.record("progress checkpoint failed: \(error.localizedDescription)", process: "app") }
            await progress(.progress(value.progress))
        } else { await progress(update) }
    }
    func advance(waveSize: Int, passed: [WARPEndpoint]) throws {
        value.cursor += waveSize
        var knownIDs = Set(value.completed.map(\.endpoint.id))
        knownIDs.formUnion(value.pending.map(\.id))
        for ep in passed where knownIDs.insert(ep.id).inserted {
            value.pending.append(ep)
        }
        try save()
    }
    func resetCursorForSupplement() throws {
        value.cursor = 0
        value.didResetCursorForSupplement = true
        try save()
    }
    func finish(_ result: ProbeResult?, endpoint: WARPEndpoint? = nil, maxCompleted: Int? = nil) throws {
        if let result {
            if let existingIdx = value.completed.firstIndex(where: { $0.endpoint.id == result.endpoint.id }) {
                if ProbeResult.isBetter(result, value.completed[existingIdx]) {
                    value.completed[existingIdx] = result
                }
            } else {
                value.completed.append(result)
            }
            if let limit = maxCompleted, limit > 0, value.completed.count > limit {
                value.completed.sort(by: ProbeResult.isBetter)
                value.completed = Array(value.completed.prefix(limit))
            }
        }
        if let target = endpoint ?? result?.endpoint {
            if let index = value.pending.firstIndex(of: target) {
                value.pending.remove(at: index)
            }
        } else if !value.pending.isEmpty {
            value.pending.removeFirst()
        }
        try save()
    }
}
