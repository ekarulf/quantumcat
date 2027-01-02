#ifndef QCAT_H
#define QCAT_H

#include <stdint.h>

enum { QCSign = 1, QCNewKEM, QCDecapsulate, QCDestroyKEM };

// Swift owns the identity. Only public keys, messages, signatures, and the
// ephemeral shared secret cross the boundary. The callback copies its output.
typedef int32_t (*QCKeyOperation)(uintptr_t context, int32_t operation,
    const uint8_t *input, int32_t count, uint8_t *output, int32_t capacity);

// The displayed code is valid only for the duration of this callback.
typedef void (*QCPairingCode)(uintptr_t context, const char *code);

// Queue one asynchronous operation. Match mobile.RenewalOp. Only writes
// carry input and the callback must copy it before returning.
enum { QCRenewalOpen = 1, QCRenewalRead, QCRenewalWrite, QCRenewalClose,
       QCRenewalBuffer = 8192 };
typedef void (*QCRenewalOperation)(uint64_t handle, uint64_t stream, int32_t operation,
    const uint8_t *input, int32_t count);

#ifndef QCAT_IMPLEMENTATION
// All returned strings are caller-owned and must be released by qc_free.
// Descriptor and open return JSON, using {"error":"..."} on failure.
char *qc_local(const uint8_t *publicKey, int32_t count);
char *qc_server(const uint8_t *descriptor, int32_t count);
char *qc_import_server(const uint8_t *descriptor, int32_t count);
// Blocking. Look up a full ID at the built-in discovery origin. With a
// saved descriptor, require the same identity and both transport keys.
char *qc_discover_server(const char *peerID, const uint8_t *saved, int32_t count);
// Allocate before starting the blocking join so cancellation can race startup.
// Call qc_pairing_cancel on dismissal or completion. Callbacks are synchronous
// and never outlive qc_pairing_join. Only the approved peer is returned.
uint64_t qc_pairing_begin(void);
// Called only when the user confirms matching codes. Returns 1 if the
// active join accepted this confirmation, otherwise 0. Does not block.
int32_t qc_pairing_confirm(uint64_t handle);
void qc_pairing_cancel(uint64_t handle);
char *qc_pairing_join(uint64_t handle, const char *invitation, const char *device,
    const uint8_t *publicKey, int32_t count, uintptr_t context, QCKeyOperation sign,
    QCPairingCode show);
// Only allow an unsigned qcat-handshake-client-v1 message for this pairing.
int32_t qc_check_client_hello(const uint8_t *msg, int32_t count, const char *localID, const char *serverID);
char *qc_open(const char *path, const char *peerID, const char *identityID,
    const uint8_t *publicKey, int32_t count, uintptr_t context, QCKeyOperation keyOperation,
    QCRenewalOperation renewalOperation);
// Complete an open, read or write. Report EOF or failure as QCRenewalClose.
void qc_renewal_result(uint64_t handle, uint64_t stream, int32_t operation,
    const uint8_t *data, int32_t count);
char *qc_set_system_address(uint64_t handle, const char *address); // before start
char *qc_start(uint64_t handle); // blocking, NULL on success
char *qc_status(uint64_t handle);
char *qc_session_status(uint64_t handle); // JSON state and optional local transport details
// Blocking for up to one second. Returns RTT in milliseconds, -1 for a
// missed reply or -2 when no valid measurement could be made.
double qc_ping6(uint64_t handle);
void qc_free(char *text);
void qc_network(uint64_t handle, const char *interfaceName, int32_t refresh);
void qc_request_renewal(uint64_t handle);
int64_t qc_last_renewal(uint64_t handle); // Unix seconds, 0 until verified
int64_t qc_direct_attempts(uint64_t handle);
void qc_send(uint64_t handle, const uint8_t *ip, int32_t count);
int32_t qc_receive_capacity(void); // minimum buffer for a complete reassembled IP packet
int32_t qc_receive(uint64_t handle, uint8_t *ip, int32_t capacity); // blocking, 0 on close
void qc_cancel(uint64_t handle); // wakes readers without waiting for worker shutdown
void qc_close(uint64_t handle); // cancels, wakes readers, waits for callbacks
#endif
#endif
