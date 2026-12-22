#ifndef COLOPHON_REHEARSAL_DERIVE_H
#define COLOPHON_REHEARSAL_DERIVE_H

#include <stdbool.h>
#include <stdint.h>

// Each pointer covers 32 bytes and the three buffers must be disjoint.
bool colophon_apple_derive_software_keys(const uint8_t seed[32], uint8_t signing[32], uint8_t agreement[32]);

#endif
