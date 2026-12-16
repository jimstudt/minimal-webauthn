//
//  webauthn.swift
//  femtoblogger
//
//  Created by Jim Studt on 4/17/26.
//

enum MinimalCBORValue: Hashable, Sendable {
    case unsigned(UInt64)
    case int(Int)
    // Relative to the exact span passed to the decoder, including nested values.
    case bytes(Range<Int>)
    case text(String)
    case array([MinimalCBORValue])
    case map([MinimalCBORValue: MinimalCBORValue])
    case bool(Bool)
    case null
}

enum MinimalCBOR {
    static func decode(_ data: Span<UInt8>) throws -> MinimalCBORValue {
        guard data.count <= 65536 else { throw MinimalCBORError.limit }
        var decoder = MinimalCBORDecoder()
        let value = try decoder.decodeValue(data)
        guard decoder.cursor == data.count else {
            throw MinimalCBORError.trailingData
        }
        return value
    }
}

/// Keep the span borrowed only for each call. The cursor and budget are shared
/// by nested items and by consecutive values in the same authenticator payload.
struct MinimalCBORDecoder {
    private(set) var cursor = 0
    private var budget = 512

    mutating func decodeValue(_ bytes: Span<UInt8>, depth: Int = 0) throws -> MinimalCBORValue {
        guard depth < 12, budget > 0 else { throw MinimalCBORError.limit }
        budget -= 1
        let header = try readByte(bytes)
        let majorType = header >> 5
        let additionalInfo = header & 0x1f

        switch majorType {
        case 0:
            return .unsigned(try readArgument(bytes, additionalInfo))
        case 1:
            let value = try readArgument(bytes, additionalInfo)
            guard value <= UInt64(Int.max) else {
                throw MinimalCBORError.integerOverflow
            }
            return .int(-1 - Int(value))
        case 2:
            let length = try readLength(bytes, additionalInfo)
            return .bytes(try readRange(bytes, count: length))
        case 3:
            let length = try readLength(bytes, additionalInfo)
            let range = try readRange(bytes, count: length)
            let text = bytes.extracting(range).withUnsafeBufferPointer { String(validating: $0, as: UTF8.self) }
            guard let text else {
                throw MinimalCBORError.invalidUTF8
            }
            return .text(text)
        case 4:
            let count = try readLength(bytes, additionalInfo)
            var values: [MinimalCBORValue] = []
            guard count <= budget else { throw MinimalCBORError.limit }
            for _ in 0..<count {
                values.append(try decodeValue(bytes, depth: depth + 1))
            }
            return .array(values)
        case 5:
            let count = try readLength(bytes, additionalInfo)
            var pairs: [MinimalCBORValue: MinimalCBORValue] = [:]
            guard count <= budget / 2 else { throw MinimalCBORError.limit }
            for _ in 0..<count {
                let key = try decodeValue(bytes, depth: depth + 1)
                switch key {
                case .text, .int, .unsigned: break
                default: throw MinimalCBORError.invalidKey
                }
                guard pairs[key] == nil else { throw MinimalCBORError.duplicateKey }
                let value = try decodeValue(bytes, depth: depth + 1)
                pairs[key] = value
            }
            return .map(pairs)
        case 7:
            return try decodeSimple(additionalInfo)
        default:
            throw MinimalCBORError.unsupportedMajorType(majorType)
        }
    }

    private mutating func decodeSimple(_ additionalInfo: UInt8) throws -> MinimalCBORValue {
        switch additionalInfo {
        case 20:
            return .bool(false)
        case 21:
            return .bool(true)
        case 22:
            return .null
        default:
            throw MinimalCBORError.unsupportedSimpleValue(additionalInfo)
        }
    }

    private mutating func readLength(_ bytes: Span<UInt8>, _ additionalInfo: UInt8) throws -> Int {
        let value = try readArgument(bytes, additionalInfo)
        guard value <= UInt64(Int.max) else {
            throw MinimalCBORError.integerOverflow
        }
        return Int(value)
    }

    private mutating func readArgument(_ bytes: Span<UInt8>, _ additionalInfo: UInt8) throws -> UInt64 {
        switch additionalInfo {
        case 0...23:
            return UInt64(additionalInfo)
        case 24:
            return UInt64(try readByte(bytes))
        case 25:
            return UInt64(try readBigEndianInteger(bytes, byteCount: 2))
        case 26:
            return UInt64(try readBigEndianInteger(bytes, byteCount: 4))
        case 27:
            return try readBigEndianInteger(bytes, byteCount: 8)
        default:
            throw MinimalCBORError.unsupportedAdditionalInfo(additionalInfo)
        }
    }

    private mutating func readBigEndianInteger(_ bytes: Span<UInt8>, byteCount: Int) throws -> UInt64 {
        guard byteCount <= bytes.count - cursor else {
            throw MinimalCBORError.truncated
        }

        var value: UInt64 = 0
        for _ in 0..<byteCount {
            value = value << 8 | UInt64(bytes[cursor])
            cursor += 1
        }
        return value
    }

    private mutating func readByte(_ bytes: Span<UInt8>) throws -> UInt8 {
        guard cursor < bytes.count else {
            throw MinimalCBORError.truncated
        }

        defer { cursor += 1 }
        return bytes[cursor]
    }

    private mutating func readRange(_ bytes: Span<UInt8>, count: Int) throws -> Range<Int> {
        guard count <= bytes.count - cursor else {
            throw MinimalCBORError.truncated
        }

        defer { cursor += count }
        return cursor..<(cursor + count)
    }
}

enum MinimalCBORError: Error, Equatable {
    case duplicateKey, invalidKey, limit
    case truncated
    case trailingData
    case integerOverflow
    case invalidUTF8
    case unsupportedAdditionalInfo(UInt8)
    case unsupportedMajorType(UInt8)
    case unsupportedSimpleValue(UInt8)
}
