#include <pyloros/pyloros.h>
#include <stdatomic.h>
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
static atomic_int state;
static bool prompt_was_read;

enum fixture_case {
    NORMAL, EARLY, UNACKED, HANG, BAD_HOST, BAD_CODE, BAD_LENGTH, BAD_FLAGS,
    BAD_KEY, BAD_PROFILE, UNKNOWN_STATE, BAD_REFUSAL, ACK_ERROR, ACK_RESOLVED,
    DELAYED_PROMPT, FAILED_PROMPT, TIMED_OUT, FAILED_POLL, INVALID_ATTEMPT,
    RAW_NEGATIVE_ONE, RAW_NEGATIVE_TWO, RAW_NEGATIVE_THREE, BAD_RESULT_SIZE,
    BAD_PROMPT_SIZE, PROMPT_EXPIRES, VERIFIED_DURING_CANCEL
};
enum { FIXTURE_ACKED_PENDING = 99 };
static enum fixture_case scenario;
static const char *const account_names[] = {
    "abi", "early", "unacked", "hang", "bad-host", "bad-code", "bad-length", "bad-flags",
    "bad-key", "bad-profile", "unknown", "bad-refusal", "ack-error", "ack-resolved",
    "delayed-prompt", "failed-prompt", "timeout", "failed-poll", "invalid-attempt",
    "raw-negative-one", "raw-negative-two", "raw-negative-three", "bad-result-size",
    "bad-prompt-size", "prompt-expires", "verified-during-cancel"
};

PYLOROS_API int32_t PYLOROS_CALL pyloros_test_waiting_after_ack(void)
{
    return atomic_load(&state) == FIXTURE_ACKED_PENDING;
}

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
    uint32_t filename = 0;
    for (uint32_t i = 0; i < size; i++) {
        if (path[i] == '/' || path[i] == '\\') {
            filename = i + 1;
        }
    }
    if (client_live) {
        return PYLOROS_E_ARGUMENT;
    }
    if (size - filename == 13 && memcmp(path + filename, "fixture-no-id", 13) == 0) {
        return PYLOROS_OK;
    }
    if (size - filename != 7 || memcmp(path + filename, "fixture", 7) != 0) {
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
    size_t index = 0;
    const size_t count = sizeof(account_names) / sizeof(account_names[0]);
    while (index < count && (account.size != strlen(account_names[index]) ||
           memcmp(account.data, account_names[index], account.size) != 0)) {
        index++;
    }
    if (index == count) {
        return PYLOROS_E_ARGUMENT;
    }
    scenario = (enum fixture_case)index;
    if (scenario == INVALID_ATTEMPT) {
        return PYLOROS_OK;
    }
    attempt_live = true;
    prompt_was_read = false;
    switch (scenario) {
    case UNACKED: state = PYLOROS_VERIFIED; break;
    case HANG: state = PYLOROS_PENDING; break;
    case UNKNOWN_STATE: state = 999; break;
    case BAD_REFUSAL: state = PYLOROS_REJECTED; break;
    case TIMED_OUT: state = PYLOROS_TIMEOUT; break;
    case RAW_NEGATIVE_ONE: state = -1; break;
    case RAW_NEGATIVE_TWO: state = -2; break;
    case RAW_NEGATIVE_THREE: state = -3; break;
    default: state = PYLOROS_PROMPT; break;
    }
    *out_attempt = attempt_id;
    return PYLOROS_OK;
}

pyloros_rc_t PYLOROS_CALL pyloros_attempt_poll(pyloros_attempt_t attempt, pyloros_result_v1 *out)
{
    if (!attempt_live || attempt != attempt_id || scenario == FAILED_POLL) {
        return PYLOROS_E_HANDLE;
    }
    if (out->struct_size != sizeof(*out)) {
        return PYLOROS_E_ABI;
    }
    int observed = atomic_load(&state);
    if (scenario == PROMPT_EXPIRES && prompt_was_read && observed == PYLOROS_PROMPT) {
        int expected = PYLOROS_PROMPT;
        atomic_compare_exchange_strong(&state, &expected, PYLOROS_PROMPT_NOT_SHOWN);
        observed = atomic_load(&state);
    }
    out->state = observed == FIXTURE_ACKED_PENDING ? PYLOROS_PENDING : observed;
    out->key_index = observed == PYLOROS_VERIFIED ? 0 : PYLOROS_NO_KEY;
    out->profile = observed == PYLOROS_VERIFIED ? PYLOROS_PROFILE_PIV_P256 : 0;
    out->flags = 0;
    out->reserved = 0;
    if (observed == PYLOROS_VERIFIED) {
        if (scenario == EARLY) out->flags = PYLOROS_RESULT_RESPONSE_BEFORE_ACK;
        if (scenario == BAD_FLAGS) out->flags = 8;
        if (scenario == BAD_KEY) out->key_index = 1;
        if (scenario == BAD_PROFILE) out->profile = PYLOROS_PROFILE_VISA_FDDA;
    }
    if (scenario == BAD_REFUSAL) {
        out->key_index = 0;
    }
    if (scenario == BAD_RESULT_SIZE) out->struct_size--;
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
    if (scenario == DELAYED_PROMPT && !prompt_was_read) {
        prompt_was_read = true;
        return PYLOROS_E_NO_PROMPT;
    }
    if (scenario == FAILED_PROMPT) {
        return PYLOROS_E_INTERNAL;
    }
    prompt_was_read = true;
    out->remaining_ms = scenario == PROMPT_EXPIRES ? 100 : 9000;
    out->prompt_id = prompt_id;
    out->host_size = 14;
    out->code_size = 9;
    memcpy(out->server_dns, "reader.invalid", out->host_size);
    memcpy(out->comparison_code, "1234-5678", out->code_size);
    if (scenario == BAD_HOST) out->server_dns[0] = 10;
    if (scenario == BAD_CODE) out->comparison_code[0] = 10;
    if (scenario == BAD_LENGTH) out->host_size = UINT32_MAX;
    if (scenario == BAD_PROMPT_SIZE) out->struct_size--;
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
    if (scenario == ACK_ERROR) {
        return PYLOROS_E_INTERNAL;
    }
    int expected = PYLOROS_PROMPT;
    int next = scenario == VERIFIED_DURING_CANCEL ? FIXTURE_ACKED_PENDING :
        (scenario == ACK_RESOLVED ? PYLOROS_REJECTED : PYLOROS_VERIFIED);
    if (!atomic_compare_exchange_strong(&state, &expected, next)) {
        return PYLOROS_E_RESOLVED;
    }
    if (scenario == ACK_RESOLVED) return PYLOROS_E_RESOLVED;
    return PYLOROS_OK;
}

pyloros_rc_t PYLOROS_CALL pyloros_attempt_cancel(pyloros_attempt_t attempt)
{
    if (!attempt_live || attempt != attempt_id) {
        return PYLOROS_E_HANDLE;
    }
    int observed = atomic_load(&state);
    do {
        if (observed >= PYLOROS_VERIFIED) return PYLOROS_E_RESOLVED;
        int next = observed == FIXTURE_ACKED_PENDING ? PYLOROS_VERIFIED : PYLOROS_CANCELLED;
        if (atomic_compare_exchange_weak(&state, &observed, next)) {
            return next == PYLOROS_CANCELLED ? PYLOROS_OK : PYLOROS_E_RESOLVED;
        }
    } while (true);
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
    if (client_live && client == client_id && attempt_live && max_wait_ms == 0) {
        return PYLOROS_E_DRAIN_TIMEOUT;
    }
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
