#include "../Bridge/QCat.h"

// Test-only exports. Free descriptors and error messages with qc_free.
char *qc_test_server(const uint8_t *descriptor, int32_t count);
char *qc_test_echo(uint64_t handle, const char *local);
uint16_t qc_test_renewal_port(void);
char *qc_test_renewal_stream(uint64_t handle, int32_t routed);
void qc_test_stop(void);
