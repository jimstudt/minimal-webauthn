//
//  webauthn.swift
//  femtoblogger
//
//  Created by Jim Studt on 4/17/26.
//

import Foundation
enum MinimalCBORValue: Hashable, Sendable {
    case unsigned(UInt64)
    case int(Int)
    case bytes(Data)
    case text(String)
    case array([MinimalCBORValue])
    case map([MinimalCBORValue: MinimalCBORValue])
    case bool(Bool)
    case null
}

enum MinimalCBOR {
    static func decode(_ data: Data) throws -> MinimalCBORValue {
        guard data.count <= 65536 else { throw MinimalCBORError.limit }
        var decoder = MinimalCBORDecoder(bytes: [UInt8](data))
        let value = try decoder.decodeValue()
        guard decoder.isAtEnd else {
            throw MinimalCBORError.trailingData
        }
        return value
    }
}

struct MinimalCBORDecoder {
    let bytes: [UInt8]
    var offset = 0

    var isAtEnd: Bool {
        offset == bytes.count
    }

    private(set) var budget = 512

    mutating func decodeValue(depth: Int = 0) throws -> MinimalCBORValue {
        guard depth < 12, budget > 0 else { throw MinimalCBORError.limit }
        budget -= 1
        let header = try readByte()
        let majorType = header >> 5
        let additionalInfo = header & 0x1f

        switch majorType {
        case 0:
            return .unsigned(try readArgument(additionalInfo))
        case 1:
            let value = try readArgument(additionalInfo)
            guard value <= UInt64(Int.max) else {
                throw MinimalCBORError.integerOverflow
            }
            return .int(-1 - Int(value))
        case 2:
            let length = try readLength(additionalInfo)
            return .bytes(try readData(count: length))
        case 3:
            let length = try readLength(additionalInfo)
            let data = try readData(count: length)
            guard let text = String(data: data, encoding: .utf8) else {
                throw MinimalCBORError.invalidUTF8
            }
            return .text(text)
        case 4:
            let count = try readLength(additionalInfo)
            var values: [MinimalCBORValue] = []
            guard count <= budget else { throw MinimalCBORError.limit }
            for _ in 0..<count {
                values.append(try decodeValue(depth: depth + 1))
            }
            return .array(values)
        case 5:
            let count = try readLength(additionalInfo)
            var pairs: [MinimalCBORValue: MinimalCBORValue] = [:]
            guard count <= budget / 2 else { throw MinimalCBORError.limit }
            for _ in 0..<count {
                let key = try decodeValue(depth: depth + 1)
                switch key {
                case .text, .int, .unsigned: break
                default: throw MinimalCBORError.invalidKey
                }
                guard pairs[key] == nil else { throw MinimalCBORError.duplicateKey }
                let value = try decodeValue(depth: depth + 1)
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

    private mutating func readLength(_ additionalInfo: UInt8) throws -> Int {
        let value = try readArgument(additionalInfo)
        guard value <= UInt64(Int.max) else {
            throw MinimalCBORError.integerOverflow
        }
        return Int(value)
    }

    private mutating func readArgument(_ additionalInfo: UInt8) throws -> UInt64 {
        switch additionalInfo {
        case 0...23:
            return UInt64(additionalInfo)
        case 24:
            return UInt64(try readByte())
        case 25:
            return UInt64(try readBigEndianInteger(byteCount: 2))
        case 26:
            return UInt64(try readBigEndianInteger(byteCount: 4))
        case 27:
            return try readBigEndianInteger(byteCount: 8)
        default:
            throw MinimalCBORError.unsupportedAdditionalInfo(additionalInfo)
        }
    }

    private mutating func readBigEndianInteger(byteCount: Int) throws -> UInt64 {
        guard byteCount <= bytes.count - offset else {
            throw MinimalCBORError.truncated
        }

        var value: UInt64 = 0
        for _ in 0..<byteCount {
            value = value << 8 | UInt64(bytes[offset])
            offset += 1
        }
        return value
    }

    private mutating func readByte() throws -> UInt8 {
        guard offset < bytes.count else {
            throw MinimalCBORError.truncated
        }

        defer { offset += 1 }
        return bytes[offset]
    }

    private mutating func readData(count: Int) throws -> Data {
        guard count <= bytes.count - offset else {
            throw MinimalCBORError.truncated
        }

        defer { offset += count }
        return Data(bytes[offset..<(offset + count)])
    }
}

enum MinimalCBORError: Error {
    case duplicateKey, invalidKey, limit
    case truncated
    case trailingData
    case integerOverflow
    case invalidUTF8
    case unsupportedAdditionalInfo(UInt8)
    case unsupportedMajorType(UInt8)
    case unsupportedSimpleValue(UInt8)
}
