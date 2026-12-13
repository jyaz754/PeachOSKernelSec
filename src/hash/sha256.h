#ifndef SHA256_H
#define SHA256_H

#include <stdint.h>
#include <stddef.h>

void sha256(const uint8_t* input, size_t length, uint8_t* output);

#endif