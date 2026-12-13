#include "sha256.h"


// equations for sha256

/*
w is the message and k is the constants for additional vairation
W(i) = Wⁱ⁻¹⁶ + σ⁰ + Wⁱ⁻⁷ + σ¹
where, 
 σ⁰ = (Wⁱ⁻¹⁵ ROTR⁷(x)) XOR (Wⁱ⁻¹⁵ ROTR¹⁸(x)) XOR (Wⁱ⁻¹⁵ SHR³(x))
 σ¹ = (Wⁱ⁻² ROTR¹⁷(x)) XOR (Wⁱ⁻² ROTR¹⁹(x)) XOR (Wⁱ⁻² SHR¹⁰(x))
 ROTRⁿ(x) = Circular right rotation of 'x' by 'n' bits
 SHRⁿ(x)  = logical right shift of 'x' by 'n' bits


 Ch(E, F, G) = (E AND F) XOR ((NOT E) AND G)
MaJ(A, B, C) = (A AND B) XOR (A AND C) XOR (B AND C)
    ∑(A)    = (A >>> 2) XOR (A >>> 13) XOR (A >>> 22)
    ∑(E)    = (E >>> 6) XOR (E >>> 11) XOR (E >>> 25)
     +      = addition modulo 2³²
from https://infosecwriteups.com/breaking-down-sha-256-algorithm-2ce61d86f7a3
*/
// rotate right helper
static uint32_t ROTR(uint32_t x, uint32_t n)
{
    // have to move every bit in 32 bit number to the right and wrap bits around
    // x is OF 32 bit number
    // n is bit positiona to rotate
    // keep the bits that go from bit shift
    uint32_t wrap = x << (32 - n);
    return (x >> n) | wrap;
}
//shift right
static uint32_t SHR(uint32_t x, uint32_t n)
{
    return (x >> n); // shift the x n bits to the right, forgeting everything that goes out of bounds
}

static uint32_t CH(uint32_t x, uint32_t y, uint32_t z)
{
    return ((x & y) ^ (~x&z));
     // basically if x bit is 1 chooses y and x is 0 chooses the z bit for that place
}

static uint32_t MAJ(uint32_t x, uint32_t y, uint32_t z)
{
    return ((x&y) ^ (x&z) ^ (y&z)); // gets whatever appears twice in the row
}

// the sigmas now 

static uint32_t BS0(uint32_t x)
{
    // big sigma 0
    return (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22));

}

static uint32_t BS1(uint32_t x)
{
    // big sigma 1
    return (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25));

}

static uint32_t SS0(uint32_t x)
{
    // small sigma 0
    return (ROTR(x, 7) ^ ROTR(x, 18) ^ SHR(x, 3));

}

static uint32_t SS1(uint32_t x)
{
    // small sigma 1
    return (ROTR(x, 17) ^ ROTR(x, 19) ^ SHR(x, 10));

}

// SHA-256 round constants
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};


static void sha256_transform(uint32_t state[8], const uint8_t block[64])
{
    uint32_t W[64];
    // message scheduling
    for (int i = 0; i < 16; i++) // creates the first 16 32 bit words
    {
        W[i] = ((uint32_t)block[i * 4] << 24) | ((uint32_t)block[i * 4 + 1] << 16) | ((uint32_t)block[i * 4 + 2] << 8) | ((uint32_t)block[i * 4 + 3]);
    }

    for (int i = 16; i < 64; i++) // creates the rest of the 32 bit words
    {
        W[i] = SS1(W[i - 2]) + W[i - 7] + SS0(W[i - 15]) + W[i - 16];
    }

    // compression
    uint32_t a, b, c, d, e, f, g, h;
    a = state[0];
    b = state[1];
    c = state[2];
    d = state[3];
    e = state[4];
    f = state[5];
    g = state[6];
    h = state[7];
    // letters for each state hash value

    uint32_t T1, T2; // temporary values
    for (int i = 0; i < 64; i++) // 64 rounds of compression
    {
        T1 = h + BS1(e) + CH(e,f,g) + K[i] + W[i];

        T2 = BS0(a) + MAJ(a,b,c);

        h = g;
        g = f;
        f = e;
        e = d + T1;
        d = c;
        c = b;
        b = a;
        a = T1 + T2;
    }
    //after add to state
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;

}

// main sha256 transform function

void sha256(const uint8_t* input, size_t length, uint8_t* output)
{
    uint32_t state[8] = {
        0x6a09e667,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19
    };

    uint8_t block[64];

    for (int message = 0; message < length; message++)
    {
        block[message] = input[message];
    }

    block[length] = 0x80;

    for (int padding = length + 1; padding < 56; padding++)
    {
        block[padding] = 0x00;
    }
    uint64_t bit_message_length = (uint64_t)length * 8;
    for (int i = 0; i < 8; i++)
    {
        block[56 + i] = (bit_message_length >> (56 - (i * 8))) & 0xFF; //that 0xFF is so that the
        // higher 1 digits get cut off so 0xFF is 00000000 11111111 so when & with anthing with 1 in the first 8
        // bit it would become zero. 
    }
    // after padding we can now do the transforms to do the actuall hash calculations
    sha256_transform(state, block);
    for (int i = 0; i < 8; i++)
    {
        output[i * 4]     = (state[i] >> 24) & 0xFF;
        output[i * 4 + 1] = (state[i] >> 16) & 0xFF;
        output[i * 4 + 2] = (state[i] >> 8) & 0xFF;
        output[i * 4 + 3] = state[i] & 0xFF;
        //appends the state to the output
    }
}