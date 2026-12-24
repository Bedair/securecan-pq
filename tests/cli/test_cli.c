#include <string.h>

#include "check.h"
#include "cli.h"

static char got[CLI_MAX_LINE + 1U];
static unsigned rekeys;
static const char *reason;

static void prov(const char *args) { strcpy(got, args); }
static void rekey(const char *args) { CHECK(args[0] == '\0'); rekeys++; }
static void rejected(const char *why) { reason = why; }

static const cli_command_t COMMANDS[] = {{"PROV", prov}, {"REKEY", rekey}};

static void type(const char *text)
{
    for (; *text != '\0'; text++) {
        cli_isr_received((uint8_t)*text);
    }
}

int main(void)
{
    char text[CLI_BUFFER + 100U];

    cli_init(COMMANDS, 2, rejected);
    type("PROV DATA 0 ab");
    cli_poll();
    CHECK(got[0] == '\0'); /* Not before the line is complete */
    type("cd\r\nREKEY\r\n\r\nREKEY\n");
    cli_poll();
    CHECK(strcmp(got, "DATA 0 abcd") == 0 && rekeys == 0U); /* One line per call */
    cli_poll();
    cli_poll();
    cli_poll();
    CHECK(rekeys == 2U && reason == NULL);

    static const char *const unknown[] = {"REKEYS\n", "REKE\n", "rekey\n", " REKEY\n"};
    for (unsigned i = 0; i < 4U; i++) {
        reason = NULL;
        type(unknown[i]);
        cli_poll();
        CHECK(reason != NULL && strcmp(reason, "UNKNOWN") == 0 && rekeys == 2U);
    }

    /* The longest line fits; one more byte rejects the line, and the next one works. */
    memset(text, 'x', sizeof text);
    memcpy(text, "PROV ", 5);
    text[CLI_MAX_LINE] = '\0';
    type(text);
    type("\n");
    cli_poll();
    CHECK(strlen(got) == CLI_MAX_LINE - 5U);
    type(text);
    type("x\nREKEY\n");
    reason = NULL;
    cli_poll();
    CHECK(strcmp(reason, "TOO_LONG") == 0);
    cli_poll();
    CHECK(rekeys == 3U);

    /* More than the buffer holds without a poll: rejected, never run in part. */
    got[0] = '\0';
    type("PROV ");
    for (unsigned i = 0; i < CLI_BUFFER; i++) {
        type("y");
    }
    cli_poll();
    type("\n");
    reason = NULL;
    cli_poll();
    CHECK(strcmp(reason, "TOO_LONG") == 0 && got[0] == '\0');
    return 0;
}
