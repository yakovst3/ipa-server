import Foundation
import Compression

/// Just enough of a ZIP reader to pull one file out of an IPA: the central
/// directory, then the entry's bytes (stored or raw-deflated).
enum ZipReader {
    struct Entry {
        let name: String
        let method: UInt16
        let compressedSize: Int
        let uncompressedSize: Int
        let localHeaderOffset: Int
    }

    static func entries(_ data: Data) -> [Entry] {
        guard let eocd = findEOCD(data) else { return [] }
        let count = Int(read16(data, eocd + 10))
        var offset = Int(read32(data, eocd + 16))
        var out: [Entry] = []
        for _ in 0..<count {
            guard offset + 46 <= data.count, read32(data, offset) == 0x02014b50 else { break }
            let method = read16(data, offset + 10)
            let compressed = Int(read32(data, offset + 20))
            let uncompressed = Int(read32(data, offset + 24))
            let nameLength = Int(read16(data, offset + 28))
            let extraLength = Int(read16(data, offset + 30))
            let commentLength = Int(read16(data, offset + 32))
            let localOffset = Int(read32(data, offset + 42))
            let nameStart = offset + 46
            guard nameStart + nameLength <= data.count else { break }
            let name = String(decoding: data[nameStart..<(nameStart + nameLength)], as: UTF8.self)
            out.append(Entry(name: name, method: method, compressedSize: compressed,
                             uncompressedSize: uncompressed, localHeaderOffset: localOffset))
            offset = nameStart + nameLength + extraLength + commentLength
        }
        return out
    }

    static func extract(_ entry: Entry, from data: Data) -> Data? {
        let offset = entry.localHeaderOffset
        guard offset + 30 <= data.count, read32(data, offset) == 0x04034b50 else { return nil }
        let nameLength = Int(read16(data, offset + 26))
        let extraLength = Int(read16(data, offset + 28))
        let start = offset + 30 + nameLength + extraLength
        guard start + entry.compressedSize <= data.count else { return nil }
        let raw = data[start..<(start + entry.compressedSize)]
        if entry.method == 0 { return Data(raw) }
        if entry.method == 8 { return inflate(Data(raw), size: entry.uncompressedSize) }
        return nil
    }

    static func inflate(_ data: Data, size: Int) -> Data? {
        guard size > 0 else { return Data() }
        var out = Data(count: size)
        let written = out.withUnsafeMutableBytes { destination -> Int in
            guard let destination = destination.bindMemory(to: UInt8.self).baseAddress else { return 0 }
            return data.withUnsafeBytes { source -> Int in
                guard let source = source.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                return compression_decode_buffer(destination, size, source, data.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard written > 0 else { return nil }
        return out.prefix(written)
    }

    private static func findEOCD(_ data: Data) -> Int? {
        guard data.count >= 22 else { return nil }
        let limit = max(0, data.count - 22 - 65535)
        var index = data.count - 22
        while index >= limit {
            if read32(data, index) == 0x06054b50 { return index }
            index -= 1
        }
        return nil
    }

    private static func read16(_ data: Data, _ offset: Int) -> UInt16 {
        guard offset + 2 <= data.count else { return 0 }
        return UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private static func read32(_ data: Data, _ offset: Int) -> UInt32 {
        guard offset + 4 <= data.count else { return 0 }
        return UInt32(data[offset]) | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16) | (UInt32(data[offset + 3]) << 24)
    }
}
