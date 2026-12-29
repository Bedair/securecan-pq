/* Reading the arguments of commands. */
#ifndef PARSE_H
#define PARSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* If *text starts with word followed by a space or the end, moves behind both. */
bool parse_word(const char **text, const char *word);

/* Reads a decimal number of at most max, followed by a space or the end, and moves behind both. */
bool parse_uint(const char **text, uint32_t max, uint32_t *value);

/* Decodes lower-case hex up to the end of text. Returns the number of bytes; 0 if malformed or more than
 * max. */
size_t parse_hex(const char *text, uint8_t *out, size_t max);

#endif
