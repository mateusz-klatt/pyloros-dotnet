#include <pyloros/pyloros.h>
#include <stdbool.h>
#include <string.h>

#ifndef FIXTURE_ABI_VERSION
#define FIXTURE_ABI_VERSION PYLOROS_ABI_V1_0
#endif

static const pyloros_client_t client_id = UINT64_C(0x100000005);
static const pyloros_attempt_t attempt_id = UINT64_C(0x200000007);
static const uint64_t prompt_id = UINT64_C(0x300000009);
static bool client_live;
static bool attempt_live;
static bool response_before_ack;
static pyloros_state_t state;

#define SIZE_OF(type) ((int32_t)sizeof(type))
#define OFFSET_OF(type, field) ((int32_t)offsetof(type, field))

/* Test-only layout description in the order checked by InteropTests. */
PYLOROS_API const int32_t *PYLOROS_CALL pyloros_test_layout(int32_t *count)
{
    static const int32_t layout[] = {
        SIZE_OF(pyloros_bytes_v1), OFFSET_OF(pyloros_bytes_v1, data),
        OFFSET_OF(pyloros_bytes_v1, size), OFFSET_OF(pyloros_bytes_v1, reserved),
        SIZE_OF(pyloros_key_v1), OFFSET_OF(pyloros_key_v1, profile),
        OFFSET_OF(pyloros_key_v1, reserved), OFFSET_OF(pyloros_key_v1, public_key_pem),
        SIZE_OF(pyloros_start_v1), OFFSET_OF(pyloros_start_v1, struct_size),
        OFFSET_OF(pyloros_start_v1, timeout_ms), OFFSET_OF(pyloros_start_v1, account_utf8),
        OFFSET_OF(pyloros_start_v1, keys), OFFSET_OF(pyloros_start_v1, key_count),
        OFFSET_OF(pyloros_start_v1, allowed_profiles),
        SIZE_OF(pyloros_result_v1), OFFSET_OF(pyloros_result_v1, struct_size),
        OFFSET_OF(pyloros_result_v1, state), OFFSET_OF(pyloros_result_v1, key_index),
        OFFSET_OF(pyloros_result_v1, profile), OFFSET_OF(pyloros_result_v1, flags),
        OFFSET_OF(pyloros_result_v1, reserved),
        SIZE_OF(pyloros_prompt_v1), OFFSET_OF(pyloros_prompt_v1, struct_size),
        OFFSET_OF(pyloros_prompt_v1, remaining_ms), OFFSET_OF(pyloros_prompt_v1, prompt_id),
        OFFSET_OF(pyloros_prompt_v1, host_size), OFFSET_OF(pyloros_prompt_v1, code_size),
        OFFSET_OF(pyloros_prompt_v1, server_dns), OFFSET_OF(pyloros_prompt_v1, comparison_code),
        OFFSET_OF(pyloros_prompt_v1, reserved),
    };
    *count = (int32_t)(sizeof(layout) / sizeof(layout[0]));
    return layout;
}

uint32_t PYLOROS_CALL pyloros_abi_version(void)
{
    return FIXTURE_ABI_VERSION;
}

pyloros_rc_t PYLOROS_CALL pyloros_client_open_remote(
    const uint8_t *path, uint32_t size, pyloros_client_t *out_client)
{
    *out_client = 0;
    if (client_live || size != 7 || memcmp(path, "fixture", 7) != 0) {
        return PYLOROS_E_ARGUMENT;
    }
    client_live = true;
    *out_client = client_id;
    return PYLOROS_OK;
}

pyloros_rc_t PYLOROS_CALL pyloros_attempt_start(
    pyloros_client_t client, const pyloros_start_v1 *input, pyloros_attempt_t *out_attempt)
{
    *out_attempt = 0;
    if (!client_live || client != client_id || attempt_live) {
        return PYLOROS_E_HANDLE;
    }
    if (input->struct_size != sizeof(*input) || input->timeout_ms != 12000 ||
        input->account_utf8.data == NULL || input->account_utf8.reserved != 0 || input->key_count != 1 ||
        input->allowed_profiles != PYLOROS_PROFILE_PIV_P256 ||
        input->keys[0].profile != PYLOROS_PROFILE_PIV_P256 || input->keys[0].reserved != 0 ||
        input->keys[0].public_key_pem.size != 4 || input->keys[0].public_key_pem.reserved != 0 ||
        memcmp(input->keys[0].public_key_pem.data, "mock", 4) != 0) {
        return PYLOROS_E_ARGUMENT;
    }
    const pyloros_bytes_v1 account = input->account_utf8;
    const bool ordinary = account.size == 3 && memcmp(account.data, "abi", 3) == 0;
    const bool early = account.size == 5 && memcmp(account.data, "early", 5) == 0;
    const bool missing_ack = account.size == 7 && memcmp(account.data, "unacked", 7) == 0;
    if (!ordinary && !early && !missing_ack) {
        return PYLOROS_E_ARGUMENT;
    }
    attempt_live = true;
    response_before_ack = early;
    state = missing_ack ? PYLOROS_VERIFIED : PYLOROS_PROMPT;
    *out_attempt = attempt_id;
    return PYLOROS_OK;
}

pyloros_rc_t PYLOROS_CALL pyloros_attempt_poll(pyloros_attempt_t attempt, pyloros_result_v1 *out)
{
    if (!attempt_live || attempt != attempt_id) {
        return PYLOROS_E_HANDLE;
    }
    if (out->struct_size != sizeof(*out)) {
        return PYLOROS_E_ABI;
    }
    out->state = state;
    out->key_index = state == PYLOROS_VERIFIED ? 0 : PYLOROS_NO_KEY;
    out->profile = state == PYLOROS_VERIFIED ? PYLOROS_PROFILE_PIV_P256 : 0;
    out->flags = state == PYLOROS_VERIFIED && response_before_ack ? PYLOROS_RESULT_RESPONSE_BEFORE_ACK : 0;
    out->reserved = 0;
    return PYLOROS_OK;
}

pyloros_rc_t PYLOROS_CALL pyloros_attempt_get_prompt(pyloros_attempt_t attempt, pyloros_prompt_v1 *out)
{
    if (!attempt_live || attempt != attempt_id) {
        return PYLOROS_E_HANDLE;
    }
    if (out->struct_size != sizeof(*out)) {
        return PYLOROS_E_ABI;
    }
    if (state != PYLOROS_PROMPT) {
        return PYLOROS_E_NO_PROMPT;
    }
    out->remaining_ms = 9000;
    out->prompt_id = prompt_id;
    out->host_size = 14;
    out->code_size = 9;
    memcpy(out->server_dns, "reader.invalid", out->host_size);
    memcpy(out->comparison_code, "1234-5678", out->code_size);
    return PYLOROS_OK;
}

pyloros_rc_t PYLOROS_CALL pyloros_attempt_ack_prompt(pyloros_attempt_t attempt, uint64_t id)
{
    if (!attempt_live || attempt != attempt_id) {
        return PYLOROS_E_HANDLE;
    }
    if (id != prompt_id) {
        return PYLOROS_E_PROMPT_ID;
    }
    state = PYLOROS_VERIFIED;
    return PYLOROS_OK;
}

pyloros_rc_t PYLOROS_CALL pyloros_attempt_cancel(pyloros_attempt_t attempt)
{
    if (!attempt_live || attempt != attempt_id) {
        return PYLOROS_E_HANDLE;
    }
    state = PYLOROS_CANCELLED;
    return PYLOROS_OK;
}

pyloros_rc_t PYLOROS_CALL pyloros_attempt_release(pyloros_attempt_t attempt)
{
    if (!attempt_live || attempt != attempt_id) {
        return PYLOROS_E_HANDLE;
    }
    attempt_live = false;
    return PYLOROS_OK;
}

pyloros_rc_t PYLOROS_CALL pyloros_client_close(pyloros_client_t client, uint32_t max_wait_ms)
{
    return client_live && client == client_id && !attempt_live && max_wait_ms == 0
        ? PYLOROS_OK : PYLOROS_E_ARGUMENT;
}

pyloros_rc_t PYLOROS_CALL pyloros_client_release(pyloros_client_t client)
{
    if (!client_live || client != client_id || attempt_live) {
        return PYLOROS_E_HANDLE;
    }
    client_live = false;
    return PYLOROS_OK;
}
