import CloudKit
import Foundation

// Only the app accesses the user's private database. Even constructing the
// container requires CloudKit entitlements, so defer it until sync is enabled.
@MainActor
final class PeerCloud: PeerCloudStore {
    private static let identifier = Bundle.main.object(forInfoDictionaryKey: "QCatCloudContainer") as? String ?? ""
    static var configured: Bool { identifier.hasPrefix("iCloud.") }

    private lazy var cloud = Self.configured ? CKContainer(identifier: Self.identifier) : nil
    private let recordID = CKRecord.ID(recordName: "servers-v1")
    private let recordType = "PeerCatalog"
    // Leave headroom for record metadata within CloudKit’s 1 MB limit.
    let maxCatalogBytes = 900 * 1024

    private func container() throws -> CKContainer {
        try Task.checkCancellation()
        guard let cloud else { throw QCatError("This build doesn’t include iCloud sync.") }
        return cloud
    }

    func account() async throws -> String {
        do {
            let id = try await container().userRecordID()
            try Task.checkCancellation()
            return id.recordName
        } catch let error as CKError {
            throw message(for: error)
        }
    }

    private func checkAccount(_ expected: String) async throws {
        guard try await account() == expected else { throw PeerSyncError.accountChanged }
    }

    private func catalog(_ record: CKRecord) throws -> Data {
        guard record.recordType == recordType, let bytes = record["catalog"] as? Data,
              bytes.count <= maxCatalogBytes else {
            throw QCatError("The iCloud server list is in an unexpected format.")
        }
        return bytes
    }

    func update(account: String, merge: (Data?) throws -> Data?) async throws -> Data? {
        let database = try container().privateCloudDatabase
        do {
            for _ in 0..<3 {
                try await checkAccount(account)
                let current: CKRecord?
                do {
                    current = try await database.record(for: recordID)
                } catch CKError.unknownItem {
                    current = nil
                }
                try await checkAccount(account)
                let bytes = try current.map(catalog)
                guard let updated = try merge(bytes) else { return bytes }
                let record = current ?? CKRecord(recordType: recordType, recordID: recordID)
                record["catalog"] = updated
                try await checkAccount(account)
                do {
                    let result = try await database.modifyRecords(
                        saving: [record], deleting: [], savePolicy: .ifServerRecordUnchanged, atomically: false
                    )
                    guard let saved = try result.saveResults[recordID]?.get() else {
                        throw QCatError("iCloud didn’t confirm the saved server list. Try again.")
                    }
                    try await checkAccount(account)
                    return try catalog(saved)
                } catch let failure as CKError {
                    let error = failure.partialErrorsByItemID?[recordID] as? CKError ?? failure
                    // Another device won the race, including during first creation.
                    // Fetch its version and repeat the merge against that change tag.
                    guard error.code == .serverRecordChanged ||
                          (current == nil && error.code == .constraintViolation) else { throw error }
                }
            }
            throw QCatError("Another device is updating the iCloud server list. Try again.")
        } catch let error as CKError {
            throw message(for: error)
        }
    }

    private func message(for error: CKError) -> Error {
        switch error.code {
        case .operationCancelled:
            return CancellationError()
        case .notAuthenticated, .managedAccountRestricted:
            return QCatError("Sign in to iCloud and allow QuantumCat to use iCloud on this device.")
        case .networkFailure, .networkUnavailable:
            return QCatError("Can’t reach iCloud. Check your connection and try again.")
        case .badContainer, .missingEntitlement, .permissionFailure, .invalidArguments, .serverRejectedRequest:
            return QCatError("Check QuantumCat’s iCloud permissions, container and CloudKit schema.")
        case .quotaExceeded:
            return QCatError("Free up space in iCloud to sync the server list.")
        default:
            return QCatError("Couldn’t sync the server list with iCloud. Try again later.")
        }
    }
}
