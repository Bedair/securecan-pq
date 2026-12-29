#include "parse.h"

#include <string.h>

bool parse_word(const char **text, const char *word)
{
    size_t len = strlen(word);

    if (strncmp(*text, word, len) != 0 || ((*text)[len] != ' ' && (*text)[len] != '\0')) {
        return false;
    }
    *text += len;
    if (**text == ' ') {
        (*text)++;
    }
    return true;
}

bool parse_uint(const char **text, uint32_t max, uint32_t *value)
{
    const char *p = *text;
    uint64_t n = 0;

    if (*p < '0' || *p > '9') {
        return false;
    }
    for (; *p >= '0' && *p <= '9'; p++) {
        n = n * 10U + (uint32_t)(*p - '0');
        if (n > max) {
            return false;
        }
    }
    if (*p != ' ' && *p != '\0') {
        return false;
    }
    *text = *p == ' ' ? p + 1 : p;
    *value = (uint32_t)n;
    return true;
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

size_t parse_hex(const char *text, uint8_t *out, size_t max)
{
    size_t n = 0;

    while (*text != '\0') {
        int high = hex_digit(text[0]);
        int low = high < 0 ? -1 : hex_digit(text[1]);

        if (low < 0 || n == max) {
            return 0;
        }
        out[n++] = (uint8_t)((high << 4) | low);
        text += 2;
    }
    return n;
}
