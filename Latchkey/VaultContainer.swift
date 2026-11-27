import Foundation
import CryptoKit

// MARK: - Layout
//
// The whole vault is ONE file made of equal-sized encrypted blocks, so it does not reveal how many
// files you have or how big each one is (only the total size, rounded up to whole blocks).
//
//   header (16 bytes)            "LKC1" + padding
//   block 0 and block 1          two alternating "superblocks": where the index is, plus a counter
//   block 2 onwards              the index (names, sizes, which blocks belong to which file) and file data
//
// Every block is 64 KB of data sealed with AES-256-GCM, with its own number and kind mixed into the
// authentication, so blocks cannot be swapped around or reused as something else unnoticed.
// A save writes new data and a new index into free blocks first, and only then flips a superblock,
// so a power cut or crash leaves the previous complete vault intact.

nonisolated struct BlockRun: Codable, Hashable {
    var start: UInt32
    var count: UInt32
}

nonisolated struct ContainerIndex: Codable {
    var items: [VaultItem] = []
    var extents: [String: [BlockRun]] = [:]     // item id -> its blocks, in order
}

private nonisolated struct Superblock: Codable {
    var generation: UInt64
    var indexLength: Int
    var indexExtents: [BlockRun]
}

nonisolated final class VaultContainer: @unchecked Sendable {
    static let blockSize = 65_536
    static let recordSize = 12 + blockSize + 16      // nonce + data + authentication tag
    static let headerSize = 16
    private static let magic = Data("LKC1".utf8)

    private nonisolated enum Kind {
        static let superblock: UInt8 = 0
        static let index: UInt8 = 1
        static let data: UInt8 = 2
    }

    private nonisolated struct Allocator {
        var used: [Bool]
        var cursor = 2

        mutating func take() -> UInt32 {
            while cursor < used.count, used[cursor] { cursor += 1 }
            if cursor == used.count { used.append(true) } else { used[cursor] = true }
            let block = UInt32(cursor)
            cursor += 1
            return block
        }

        mutating func release(_ block: UInt32) {
            let i = Int(block)
            if i < used.count { used[i] = false }
            cursor = min(cursor, i)
        }
    }

    private let key: SymmetricKey
    private let handle: FileHandle
    private let lock = NSLock()

    private var index = ContainerIndex()
    private var generation: UInt64 = 0
    private var indexRuns: [BlockRun] = []
    private var previousIndexRuns: [BlockRun] = []
    private var allocator: Allocator?
    private var staged: [(item: VaultItem, runs: [BlockRun])] = []

    private init(key: SymmetricKey, handle: FileHandle) {
        self.key = key
        self.handle = handle
    }

    // MARK: Opening and creating

    static func create(at url: URL, key: SymmetricKey) throws -> VaultContainer {
        var header = magic
        header.append(Data(count: headerSize - magic.count))
        guard FileManager.default.createFile(atPath: url.path, contents: header,
                                             attributes: [.posixPermissions: 0o600]) else {
            throw VaultError.crypto
        }
        let container = VaultContainer(key: key, handle: try FileHandle(forUpdating: url))
        container.lock.lock()
        defer { container.lock.unlock() }
        try container.commitLocked()        // generation 1
        try container.commitLocked()        // generation 2, so both superblocks hold a valid copy
        return container
    }

    static func open(at url: URL, key: SymmetricKey) throws -> VaultContainer {
        let handle = try FileHandle(forUpdating: url)
        let container = VaultContainer(key: key, handle: handle)
        do {
            try container.load()
        } catch {
            try? handle.close()
            throw error
        }
        return container
    }

    /// True if this key really opens the container. Nothing is changed.
    static func canOpen(at url: URL, key: SymmetricKey) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let container = VaultContainer(key: key, handle: handle)
        return (try? container.load()) != nil
    }

    func close() {
        lock.lock()
        defer { lock.unlock() }
        try? handle.close()
    }

    var items: [VaultItem] {
        lock.lock()
        defer { lock.unlock() }
        return index.items
    }

    // MARK: Adding files

    /// Encrypts a file into free blocks. It only becomes part of the vault after `commitStaged()`.
    func stage(file src: URL, as path: String) throws -> VaultItem {
        let input = try FileHandle(forReadingFrom: src)
        defer { try? input.close() }
        return try stage(path: path) { emit in
            while true {
                let part = try Self.readFull(input, Self.blockSize * 16)
                if part.isEmpty { break }
                try emit(part)
            }
        }
    }

    /// Lets the caller push any amount of data in any size of pieces; it is cut into blocks here.
    func stage(path: String, id: UUID = UUID(), added: Double? = nil,
               produce: ((Data) throws -> Void) throws -> Void) throws -> VaultItem {
        lock.lock()
        defer { lock.unlock() }

        var alloc = try allocator ?? makeAllocator()
        var blocks: [UInt32] = []
        var buffer = Data()
        var size: Int64 = 0

        func flush(final: Bool) throws {
            while buffer.count >= Self.blockSize || (final && !buffer.isEmpty) {
                let n = min(buffer.count, Self.blockSize)
                let block = alloc.take()
                blocks.append(block)
                try writeBlock(block, plain: Data(buffer.prefix(n)), kind: Kind.data)
                buffer.removeFirst(n)
            }
        }

        do {
            try produce { data in
                size += Int64(data.count)
                buffer.append(data)
                try flush(final: false)
            }
            try flush(final: true)
        } catch {
            for block in blocks { alloc.release(block) }
            allocator = alloc
            throw error
        }
        allocator = alloc

        let item = VaultItem(id: id, path: path, size: size,
                             added: added ?? Date().timeIntervalSinceReferenceDate)
        staged.append((item: item, runs: Self.runs(from: blocks)))
        return item
    }

    /// Makes everything staged so far part of the vault, in one safe step.
    func commitStaged() throws {
        lock.lock()
        defer { lock.unlock() }
        guard !staged.isEmpty else { return }
        let before = index
        for entry in staged {
            index.items.append(entry.item)
            index.extents[entry.item.id.uuidString] = entry.runs
        }
        staged = []
        allocator = nil
        do {
            try commitLocked()
        } catch {
            index = before
            throw error
        }
    }

    func discardStaged() {
        lock.lock()
        defer { lock.unlock() }
        staged = []
        allocator = nil
    }

    // MARK: Reading files

    func forEachChunk(of item: VaultItem, _ body: (Data) throws -> Void) throws {
        lock.lock()
        defer { lock.unlock() }
        guard let runs = index.extents[item.id.uuidString] else { throw VaultError.crypto }
        var remaining = item.size
        for run in runs {
            for block in run.start..<(run.start + run.count) {
                if remaining <= 0 { return }
                let plain = try readBlock(block, kind: Kind.data)
                let take = Int(min(remaining, Int64(Self.blockSize)))
                try body(Data(plain.prefix(take)))
                remaining -= Int64(take)
            }
        }
        if remaining > 0 { throw VaultError.crypto }       // blocks are missing
    }

    func readAll(_ item: VaultItem) throws -> Data {
        var out = Data()
        try forEachChunk(of: item) { out.append($0) }
        return out
    }

    func write(_ item: VaultItem, to destination: URL) throws {
        FileManager.default.createFile(atPath: destination.path, contents: nil)
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }
        try forEachChunk(of: item) { try output.write(contentsOf: $0) }
    }

    /// SHA-256 of a file's contents, used to prove a migration copied everything exactly.
    func digest(of item: VaultItem) throws -> Data {
        var hasher = SHA256()
        try forEachChunk(of: item) { hasher.update(data: $0) }
        return Data(hasher.finalize())
    }

    // MARK: Deleting

    /// Removes files from the vault and overwrites the freed blocks.
    func delete(_ ids: Set<UUID>) throws {
        lock.lock()
        defer { lock.unlock() }
        let before = index
        var freed: [BlockRun] = []
        for id in ids {
            if let runs = index.extents.removeValue(forKey: id.uuidString) { freed += runs }
        }
        index.items.removeAll { ids.contains($0.id) }
        do {
            try commitLocked()
        } catch {
            index = before
            throw error
        }
        scrub(freed)
    }

    // MARK: Inside: saving

    /// Writes the index into free blocks, then flips a superblock to point at it.
    private func commitLocked() throws {
        let json = try JSONEncoder().encode(index)
        let needed = max(1, (json.count + Self.blockSize - 1) / Self.blockSize)

        // The index of this generation and of the previous one stay protected until they are retired.
        var alloc = try makeAllocator()
        var blocks: [UInt32] = []
        for _ in 0..<needed { blocks.append(alloc.take()) }

        for (i, block) in blocks.enumerated() {
            let from = i * Self.blockSize
            let to = min(json.count, from + Self.blockSize)
            try writeBlock(block, plain: json.subdata(in: from..<to), kind: Kind.index)
        }

        let superblock = Superblock(generation: generation + 1,
                                    indexLength: json.count,
                                    indexExtents: Self.runs(from: blocks))
        let payload = try JSONEncoder().encode(superblock)
        guard payload.count + 4 <= Self.blockSize else { throw VaultError.crypto }
        var framed = Data()
        var length = UInt32(payload.count).bigEndian
        framed.append(Data(bytes: &length, count: 4))
        framed.append(payload)

        try handle.synchronize()                    // data and index are safely on disk first
        try writeBlock(UInt32((generation + 1) % 2), plain: framed, kind: Kind.superblock)
        try handle.synchronize()

        let retired = previousIndexRuns
        previousIndexRuns = indexRuns
        indexRuns = superblock.indexExtents
        generation += 1
        scrub(retired)                              // the index from two saves ago is no longer needed
    }

    /// Overwrites blocks with freshly encrypted zeros, so old contents do not linger.
    private func scrub(_ runs: [BlockRun]) {
        for run in runs {
            for block in run.start..<(run.start + run.count) {
                try? writeBlock(block, plain: Data(), kind: Kind.data)
            }
        }
        try? handle.synchronize()
    }

    // MARK: Inside: loading

    private func load() throws {
        try handle.seek(toOffset: 0)
        guard let head = try handle.read(upToCount: 4), head == Self.magic else { throw VaultError.crypto }

        var candidates: [Superblock] = []
        for slot in [UInt32(0), UInt32(1)] {
            if let sb = try? readSuperblock(slot) { candidates.append(sb) }
        }
        candidates.sort { $0.generation > $1.generation }

        for sb in candidates {
            if let loaded = try? readIndex(for: sb) {
                index = loaded
                generation = sb.generation
                indexRuns = sb.indexExtents
                if let other = candidates.first(where: { $0.generation != sb.generation }) {
                    previousIndexRuns = other.indexExtents
                }
                return
            }
        }
        throw VaultError.crypto
    }

    private func readSuperblock(_ slot: UInt32) throws -> Superblock {
        let plain = try readBlock(slot, kind: Kind.superblock)
        guard plain.count >= 4 else { throw VaultError.crypto }
        let length = Int(plain.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) })
        guard length > 0, 4 + length <= plain.count else { throw VaultError.crypto }
        return try JSONDecoder().decode(Superblock.self, from: plain.subdata(in: 4..<(4 + length)))
    }

    private func readIndex(for sb: Superblock) throws -> ContainerIndex {
        var json = Data()
        for run in sb.indexExtents {
            for block in run.start..<(run.start + run.count) {
                json.append(try readBlock(block, kind: Kind.index))
            }
        }
        guard json.count >= sb.indexLength else { throw VaultError.crypto }
        return try JSONDecoder().decode(ContainerIndex.self, from: Data(json.prefix(sb.indexLength)))
    }

    // MARK: Inside: blocks

    private func offset(of block: UInt32) -> UInt64 {
        UInt64(Self.headerSize) + UInt64(block) * UInt64(Self.recordSize)
    }

    private func authData(_ block: UInt32, _ kind: UInt8) -> Data {
        var big = block.bigEndian
        var d = Data(bytes: &big, count: 4)
        d.append(kind)
        return d
    }

    private func writeBlock(_ block: UInt32, plain: Data, kind: UInt8) throws {
        var padded = plain
        if padded.count < Self.blockSize { padded.append(Data(count: Self.blockSize - padded.count)) }
        let box = try AES.GCM.seal(padded, using: key, authenticating: authData(block, kind))
        guard let combined = box.combined else { throw VaultError.crypto }
        try handle.seek(toOffset: offset(of: block))
        try handle.write(contentsOf: combined)
    }

    private func readBlock(_ block: UInt32, kind: UInt8) throws -> Data {
        try handle.seek(toOffset: offset(of: block))
        let record = try Self.readFull(handle, Self.recordSize)
        guard record.count == Self.recordSize else { throw VaultError.crypto }
        let box = try AES.GCM.SealedBox(combined: record)
        return try AES.GCM.open(box, using: key, authenticating: authData(block, kind))
    }

    private static func readFull(_ handle: FileHandle, _ count: Int) throws -> Data {
        var out = Data()
        while out.count < count {
            guard let part = try handle.read(upToCount: count - out.count), !part.isEmpty else { break }
            out.append(part)
        }
        return out
    }

    // MARK: Inside: free space

    /// Free blocks are worked out from what is actually in use, so a crash can never leak space.
    private func makeAllocator() throws -> Allocator {
        let end = try handle.seekToEnd()
        let total = end > UInt64(Self.headerSize)
            ? Int((end - UInt64(Self.headerSize)) / UInt64(Self.recordSize)) : 0
        var used = [Bool](repeating: false, count: max(total, 2))

        func mark(_ runs: [BlockRun]) {
            for run in runs {
                let last = Int(run.start) + Int(run.count)
                if last > used.count { used.append(contentsOf: [Bool](repeating: false, count: last - used.count)) }
                for b in Int(run.start)..<last { used[b] = true }
            }
        }

        used[0] = true
        used[1] = true
        for runs in index.extents.values { mark(runs) }
        for entry in staged { mark(entry.runs) }
        mark(indexRuns)
        mark(previousIndexRuns)
        return Allocator(used: used)
    }

    private static func runs(from blocks: [UInt32]) -> [BlockRun] {
        var out: [BlockRun] = []
        for block in blocks {
            if let last = out.last, last.start + last.count == block {
                out[out.count - 1].count += 1
            } else {
                out.append(BlockRun(start: block, count: 1))
            }
        }
        return out
    }
}
