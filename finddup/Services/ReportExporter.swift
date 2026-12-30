import Foundation
import UniformTypeIdentifiers

// MARK: - Export format

enum ReportExportFormat: String, CaseIterable, Identifiable, Sendable {
    case jsonl
    case json
    case csv
    
    var id: String { rawValue }
    
    var fileExtension: String { rawValue }
    
    var defaultFileName: String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        let stamp = formatter.string(from: Date())
        return "finddup-report-\(stamp).\(fileExtension)"
    }
    
    var contentType: UTType {
        switch self {
        case .json: return .json
        case .jsonl: return UTType(filenameExtension: "jsonl") ?? .plainText
        case .csv: return .commaSeparatedText
        }
    }
}

// MARK: - Report schema (finddup.report.v1 — shared across macOS & Windows)

struct DuplicateReport: Codable, Sendable {
    let schemaVersion: String
    let generatedAt: String
    let platform: String
    let scanRoots: [String]
    let totalFilesScanned: Int
    let summary: DuplicateReportSummary
    let groups: [DuplicateReportGroup]
    
    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case generatedAt = "generated_at"
        case platform
        case scanRoots = "scan_roots"
        case totalFilesScanned = "total_files_scanned"
        case summary
        case groups
    }
}

struct DuplicateReportSummary: Codable, Sendable {
    let groupCount: Int
    let duplicateFileCount: Int
    let reclaimableBytes: Int64
    let markedForDeleteCount: Int
    let markedReclaimableBytes: Int64
    let unverifiedGroupCount: Int
    let purposeRiskGroupCount: Int
    
    enum CodingKeys: String, CodingKey {
        case groupCount = "group_count"
        case duplicateFileCount = "duplicate_file_count"
        case reclaimableBytes = "reclaimable_bytes"
        case markedForDeleteCount = "marked_for_delete_count"
        case markedReclaimableBytes = "marked_reclaimable_bytes"
        case unverifiedGroupCount = "unverified_group_count"
        case purposeRiskGroupCount = "purpose_risk_group_count"
    }
}

struct DuplicateReportGroup: Codable, Sendable {
    let groupId: String
    let hash: String
    let hashAlgorithm: String
    let isVerified: Bool
    let needsReview: Bool
    let fileSize: Int64
    let duplicateCount: Int
    let reclaimableBytes: Int64
    let isPackageGroup: Bool
    let purposeRisk: String
    let files: [DuplicateReportFile]
    
    enum CodingKeys: String, CodingKey {
        case groupId = "group_id"
        case hash
        case hashAlgorithm = "hash_algorithm"
        case isVerified = "is_verified"
        case needsReview = "needs_review"
        case fileSize = "file_size"
        case duplicateCount = "duplicate_count"
        case reclaimableBytes = "reclaimable_bytes"
        case isPackageGroup = "is_package_group"
        case purposeRisk = "purpose_risk"
        case files
    }
}

struct DuplicateReportFile: Codable, Sendable {
    let path: String
    let name: String
    let parentDir: String
    let `extension`: String
    let size: Int64
    let mtimeIso: String
    let mtimeEpoch: Int64
    let isNetwork: Bool
    let isPackage: Bool
    let suggestedAction: String
    let userMarkedForDelete: Bool
    
    enum CodingKeys: String, CodingKey {
        case path
        case name
        case parentDir = "parent_dir"
        case `extension` = "extension"
        case size
        case mtimeIso = "mtime_iso"
        case mtimeEpoch = "mtime_epoch"
        case isNetwork = "is_network"
        case isPackage = "is_package"
        case suggestedAction = "suggested_action"
        case userMarkedForDelete = "user_marked_for_delete"
    }
}

// MARK: - JSONL envelope records

private struct JSONLMetaRecord: Encodable {
    let recordType = "meta"
    let schemaVersion: String
    let generatedAt: String
    let platform: String
    let scanRoots: [String]
    let totalFilesScanned: Int
    let summary: DuplicateReportSummary
    
    enum CodingKeys: String, CodingKey {
        case recordType = "record_type"
        case schemaVersion = "schema_version"
        case generatedAt = "generated_at"
        case platform
        case scanRoots = "scan_roots"
        case totalFilesScanned = "total_files_scanned"
        case summary
    }
}

private struct JSONLGroupRecord: Encodable {
    let recordType = "group"
    let group: DuplicateReportGroup
    
    enum CodingKeys: String, CodingKey {
        case recordType = "record_type"
        case group
    }
}

// MARK: - Exporter

enum ReportExporter: Sendable {
    static let schemaVersion = "finddup.report.v1"
    
    static func buildReport(
        groups: [DuplicateGroup],
        selectedForDelete: Set<URL>,
        scanRoots: [URL],
        totalFilesScanned: Int
    ) -> DuplicateReport {
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime]
        
        var duplicateFileCount = 0
        var reclaimableBytes: Int64 = 0
        var markedForDeleteCount = 0
        var markedReclaimableBytes: Int64 = 0
        var unverifiedGroupCount = 0
        var purposeRiskGroupCount = 0
        
        var reportGroups: [DuplicateReportGroup] = []
        reportGroups.reserveCapacity(groups.count)
        
        for group in groups {
            let risk = group.packageIdentityMismatch
                ? PackageIdentity.purposeRisk(for: group.files)
                : .none
            let riskName = purposeRiskString(risk)
            
            if group.needsReview && !group.isVerified {
                unverifiedGroupCount += 1
            }
            if group.packageIdentityMismatch {
                purposeRiskGroupCount += 1
            }
            duplicateFileCount += group.files.count
            reclaimableBytes += group.duplicateSize
            
            var reportFiles: [DuplicateReportFile] = []
            reportFiles.reserveCapacity(group.files.count)
            
            for (index, file) in group.files.enumerated() {
                let marked = selectedForDelete.contains(file.url)
                if marked {
                    markedForDeleteCount += 1
                    markedReclaimableBytes += group.fileSize
                }
                let suggested: String
                if group.packageIdentityMismatch {
                    suggested = "review"
                } else if index == 0 {
                    suggested = "keep"
                } else {
                    suggested = "delete"
                }
                
                let url = file.url
                reportFiles.append(DuplicateReportFile(
                    path: file.pathKey,
                    name: url.lastPathComponent,
                    parentDir: url.deletingLastPathComponent().path.standardizedPath,
                    extension: url.pathExtension.lowercased(),
                    size: file.size,
                    mtimeIso: iso.string(from: file.modificationDate),
                    mtimeEpoch: Int64(file.modificationDate.timeIntervalSince1970),
                    isNetwork: VolumeKind.isNetwork(url),
                    isPackage: file.isPackage,
                    suggestedAction: suggested,
                    userMarkedForDelete: marked
                ))
            }
            
            reportGroups.append(DuplicateReportGroup(
                groupId: group.id.uuidString,
                hash: group.hash,
                hashAlgorithm: hashAlgorithm(from: group.hash),
                isVerified: group.isVerified,
                needsReview: group.needsReview,
                fileSize: group.fileSize,
                duplicateCount: group.files.count,
                reclaimableBytes: group.duplicateSize,
                isPackageGroup: group.isPackageGroup,
                purposeRisk: riskName,
                files: reportFiles
            ))
        }
        
        let summary = DuplicateReportSummary(
            groupCount: reportGroups.count,
            duplicateFileCount: duplicateFileCount,
            reclaimableBytes: reclaimableBytes,
            markedForDeleteCount: markedForDeleteCount,
            markedReclaimableBytes: markedReclaimableBytes,
            unverifiedGroupCount: unverifiedGroupCount,
            purposeRiskGroupCount: purposeRiskGroupCount
        )
        
        return DuplicateReport(
            schemaVersion: schemaVersion,
            generatedAt: iso.string(from: Date()),
            platform: "macos",
            scanRoots: scanRoots.map { $0.path.standardizedPath },
            totalFilesScanned: totalFilesScanned,
            summary: summary,
            groups: reportGroups
        )
    }
    
    static func encode(_ report: DuplicateReport, format: ReportExportFormat) throws -> Data {
        switch format {
        case .json:
            return try encodeJSON(report)
        case .jsonl:
            return try encodeJSONL(report)
        case .csv:
            return encodeCSV(report)
        }
    }
    
    static func encodeJSON(_ report: DuplicateReport) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(report)
    }
    
    static func encodeJSONL(_ report: DuplicateReport) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        var out = Data()
        let newline = Data([0x0A])
        
        let meta = JSONLMetaRecord(
            schemaVersion: report.schemaVersion,
            generatedAt: report.generatedAt,
            platform: report.platform,
            scanRoots: report.scanRoots,
            totalFilesScanned: report.totalFilesScanned,
            summary: report.summary
        )
        out.append(try encoder.encode(meta))
        out.append(newline)
        
        for group in report.groups {
            let line = try encoder.encode(JSONLGroupRecord(group: group))
            out.append(line)
            out.append(newline)
        }
        return out
    }
    
    static func encodeCSV(_ report: DuplicateReport) -> Data {
        var lines: [String] = []
        lines.reserveCapacity(report.summary.duplicateFileCount + 1)
        lines.append("group_id,hash,hash_algorithm,is_verified,purpose_risk,file_size,suggested_action,user_marked_for_delete,mtime_iso,path")
        for group in report.groups {
            for file in group.files {
                let row = [
                    csvEscape(group.groupId),
                    csvEscape(group.hash),
                    csvEscape(group.hashAlgorithm),
                    group.isVerified ? "true" : "false",
                    csvEscape(group.purposeRisk),
                    String(group.fileSize),
                    csvEscape(file.suggestedAction),
                    file.userMarkedForDelete ? "true" : "false",
                    csvEscape(file.mtimeIso),
                    csvEscape(file.path)
                ].joined(separator: ",")
                lines.append(row)
            }
        }
        // UTF-8 BOM so Excel opens CJK paths cleanly.
        var data = Data([0xEF, 0xBB, 0xBF])
        if let body = (lines.joined(separator: "\n") + "\n").data(using: .utf8) {
            data.append(body)
        }
        return data
    }
    
    private static func csvEscape(_ value: String) -> String {
        if value.contains(",") || value.contains("\"") || value.contains("\n") || value.contains("\r") {
            return "\"" + value.replacingOccurrences(of: "\"", with: "\"\"") + "\""
        }
        return value
    }
    
    private static func hashAlgorithm(from hash: String) -> String {
        if hash.hasPrefix("t128f:") { return "t128f" }
        if hash.hasPrefix("t128:") { return "t128" }
        if hash.hasPrefix("pkgv:") { return "pkgv" }
        if hash.hasPrefix("pkg:") { return "pkg" }
        if hash.hasPrefix("sha256:") || hash.count == 64 { return "sha256" }
        return "unknown"
    }
    
    private static func purposeRiskString(_ risk: PackageIdentity.PurposeRisk) -> String {
        switch risk {
        case .none: return "none"
        case .localeVariants: return "locale_variants"
        case .multiProductRole: return "multi_product_role"
        case .packageShell: return "package_shell"
        case .differentNames: return "different_names"
        }
    }
}

// MARK: - AI Agent Deletion Plan Import (finddup.plan.v1)

struct DeletionPlan: Codable, Sendable {
    var schemaVersion: String?
    var allowDeleteAllInGroup: Bool?
    var items: [DeletionPlanItem]?
    /// Shorthand supported for simple scripts/agents: `{"delete_paths": ["/a", "/b"]}`.
    var deletePaths: [String]?
    
    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case allowDeleteAllInGroup = "allow_delete_all_in_group"
        case items
        case deletePaths = "delete_paths"
    }
    
    var resolvedItems: [DeletionPlanItem] {
        var result = items ?? []
        if let paths = deletePaths {
            for p in paths {
                result.append(DeletionPlanItem(path: p))
            }
        }
        return result
    }
}

struct DeletionPlanItem: Codable, Sendable {
    let path: String
    var expectedSize: Int64?
    var expectedMtimeEpoch: Int64?
    var reason: String?
    
    enum CodingKeys: String, CodingKey {
        case path
        case expectedSize = "expected_size"
        case expectedMtimeEpoch = "expected_mtime_epoch"
        case reason
    }
    
    init(path: String, expectedSize: Int64? = nil, expectedMtimeEpoch: Int64? = nil, reason: String? = nil) {
        self.path = path
        self.expectedSize = expectedSize
        self.expectedMtimeEpoch = expectedMtimeEpoch
        self.reason = reason
    }
}

struct DeletionPlanMatchResult: Sendable, Equatable {
    var selectedURLs: Set<URL> = []
    var matchedCount: Int = 0
    var skippedChangedCount: Int = 0
    var skippedNotFoundCount: Int = 0
    var protectedGroupsCount: Int = 0
}

enum DeletionPlanMatcher: Sendable {
    /// Decode JSON deletion plan (either `finddup.plan.v1` or `{"delete_paths": [...]}`).
    static func decode(from data: Data) throws -> DeletionPlan {
        try JSONDecoder().decode(DeletionPlan.self, from: data)
    }
    
    /// Match a deletion plan against current scan groups.
    /// Safety rails:
    /// 1) Verifies `expected_size` and `expected_mtime_epoch` when provided.
    /// 2) Never marks ALL members of a group unless `allowDeleteAllInGroup` is explicitly true.
    static func apply(
        plan: DeletionPlan,
        to groups: [DuplicateGroup]
    ) -> DeletionPlanMatchResult {
        var byPath: [String: (groupIndex: Int, file: FileInfo)] = [:]
        for (gi, group) in groups.enumerated() {
            for file in group.files {
                byPath[file.pathKey] = (gi, file)
            }
        }
        
        var result = DeletionPlanMatchResult()
        var pendingByGroup: [Int: [FileInfo]] = [:]
        var seenPaths = Set<String>()
        
        for item in plan.resolvedItems {
            let key = item.path.standardizedPath
            guard seenPaths.insert(key).inserted else { continue }
            guard let hit = byPath[key] else {
                result.skippedNotFoundCount += 1
                continue
            }
            if let expectedSize = item.expectedSize, hit.file.size != expectedSize {
                result.skippedChangedCount += 1
                continue
            }
            if let expectedMtime = item.expectedMtimeEpoch,
               Int64(hit.file.modificationDate.timeIntervalSince1970) != expectedMtime {
                result.skippedChangedCount += 1
                continue
            }
            pendingByGroup[hit.groupIndex, default: []].append(hit.file)
        }
        
        let allowAll = plan.allowDeleteAllInGroup ?? false
        for (gi, matchedFiles) in pendingByGroup {
            let group = groups[gi]
            if !allowAll && matchedFiles.count >= group.files.count {
                // Keep index 0 (preferred keep copy) and only mark the rest.
                result.protectedGroupsCount += 1
                let keepKey = group.files.first?.pathKey
                for file in matchedFiles where file.pathKey != keepKey {
                    result.selectedURLs.insert(file.url)
                    result.matchedCount += 1
                }
            } else {
                for file in matchedFiles {
                    result.selectedURLs.insert(file.url)
                    result.matchedCount += 1
                }
            }
        }
        
        return result
    }
}
