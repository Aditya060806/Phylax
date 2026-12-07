/* Benign demo functions for the Rosetta view: the same C source,
 * compiled for many chips, to show bytes diverge while P-code converges. */
#include <stdint.h>
#include <stddef.h>

__attribute__((noinline)) uint32_t djb2_hash(const char *s) {
    uint32_t h = 5381;
    while (*s) h = h * 33 + (uint8_t)*s++;
    return h;
}

/* RFC 1071 internet checksum: the kind of routine network tools contain. */
__attribute__((noinline)) uint16_t inet_checksum(const uint16_t *buf, size_t len) {
    uint32_t sum = 0;
    while (len > 1) { sum += *buf++; len -= 2; }
    if (len) sum += *(const uint8_t *)buf;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

/* Single-byte XOR decode: a common way to hide configuration strings. */
__attribute__((noinline)) void xor_decode(char *buf, size_t len, uint8_t key) {
    for (size_t i = 0; i < len; i++) buf[i] ^= key;
}

int main(int argc, char **argv) {
    char msg[] = "phylax";
    xor_decode(msg, sizeof msg - 1, 0x22);
    return (int)(djb2_hash(argc > 1 ? argv[1] : msg) ^ inet_checksum((const uint16_t *)msg, 6));
}
