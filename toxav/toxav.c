/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#include "tox_av.h"
#include "tox_av_private.h"
#include "toxav_struct.h"

#include <assert.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "audio.h"
#include "bwcontroller.h"
#include "msi.h"
#include "rtp.h"
#include "video.h"

#include "../toxcore/ccompat.h"
#include "../toxcore/logger.h"
#include "../toxcore/mem.h"
#include "../toxcore/mono_time.h"
#include "../toxcore/net.h"
#include "../toxcore/os_memory.h"
#include "../toxcore/util.h"

#define VIDEO_SEND_X_KEYFRAMES_FIRST 7 // force the first n frames to be keyframes!

// iteration interval that is used when no call is active
#define IDLE_ITERATION_INTERVAL_MS 1000

typedef struct ToxAVCall ToxAVCall;

static ToxAVCall *_Nullable call_get(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number);
static RTPSession *_Nullable rtp_session_get(ToxAVCall *_Nullable call, int payload_type);
static BWController *_Nullable bwc_controller_get(const ToxAVCall *_Nullable call);

void tox_av_callback_send_lossy_packet(Tox_Av *av, tox_av_send_lossy_packet_cb *callback, void *user_data)
{
    pthread_mutex_lock(av->send_mutex);
    av->send_lossy = callback;
    av->send_lossy_user_data = user_data;
    pthread_mutex_unlock(av->send_mutex);
}

void tox_av_callback_send_lossless_packet(Tox_Av *av, tox_av_send_lossless_packet_cb *callback,
        void *user_data)
{
    pthread_mutex_lock(av->send_mutex);
    av->send_lossless = callback;
    av->send_lossless_user_data = user_data;
    pthread_mutex_unlock(av->send_mutex);
}

/** Where the friend is in the connected friends, or would go. Assumes mutex locked. */
static uint32_t connected_index(const Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number)
{
    uint32_t low = 0;
    uint32_t high = av->connected_count;

    while (low < high) {
        const uint32_t mid = low + (high - low) / 2;

        if (av->connected[mid] < friend_number) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }

    return low;
}

/** Assumes mutex locked. */
static bool friend_is_connected(const Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number)
{
    if (av->friend_connected != nullptr) {
        return av->friend_connected(friend_number, av->friend_connected_user_data);
    }

    const uint32_t i = connected_index(av, friend_number);
    return i < av->connected_count && av->connected[i] == friend_number;
}

static void callback_bwc(BWController *_Nonnull bwc, Tox_Av_Friend_Number friend_number, float loss, void *_Nonnull user_data);

static int msi_send_packet(void *_Nonnull user_data, Tox_Av_Friend_Number friend_number, const uint8_t *_Nonnull data, size_t length)
{
    Tox_Av *av = (Tox_Av *)user_data;
    const size_t length_new = length + 1;
    VLA(uint8_t, data_new, length_new);
    data_new[0] = MSI_PACKET_ID;
    memcpy(data_new + 1, data, length);

    pthread_mutex_lock(av->send_mutex);
    tox_av_send_lossless_packet_cb *send_lossless = av->send_lossless;
    void *send_lossless_user_data = av->send_lossless_user_data;
    pthread_mutex_unlock(av->send_mutex);

    if (send_lossless == nullptr) {
        return -1;
    }

    return send_lossless(av, friend_number, data_new, length_new, send_lossless_user_data) ? 0 : -1;
}

static void handle_msi_packet(Tox_Av *_Nonnull toxav, Tox_Av_Friend_Number friend_number, const uint8_t *_Nonnull data, size_t length)
{
    if (length < 2) {
        LOGGER_ERROR(toxav->log, "MSI packet is less than 2 bytes in size");
        return;
    }

    msi_handle_packet(toxav->msi, toxav->log, friend_number, data + 1, length - 1);
}

static int rtp_send_packet(void *_Nonnull user_data, const uint8_t *_Nonnull data, uint16_t length)
{
    const ToxAVCall *call = (const ToxAVCall *)user_data;
    Tox_Av *av = call->av;

    pthread_mutex_lock(av->send_mutex);
    tox_av_send_lossy_packet_cb *send_lossy = av->send_lossy;
    void *send_lossy_user_data = av->send_lossy_user_data;
    pthread_mutex_unlock(av->send_mutex);

    if (send_lossy == nullptr) {
        return -1;
    }

    return send_lossy(av, call->friend_number, data, length, send_lossy_user_data) ? 0 : -1;
}

static void rtp_add_recv(void *_Nullable user_data, uint32_t bytes)
{
    BWController *bwc = (BWController *)user_data;
    bwc_add_recv(bwc, bytes);
}

static void rtp_add_lost(void *_Nullable user_data, uint32_t bytes)
{
    BWController *bwc = (BWController *)user_data;
    bwc_add_lost(bwc, bytes);
}

static void handle_rtp_packet(Tox_Av *_Nonnull toxav, Tox_Av_Friend_Number friend_number, const uint8_t *_Nonnull data, size_t length)
{
    ToxAVCall *call = call_get(toxav, friend_number);

    if (call == nullptr) {
        return;
    }

    RTPSession *session = rtp_session_get(call, data[0]);

    if (session == nullptr) {
        return;
    }

    if (!rtp_session_is_receiving_active(session)) {
        return;
    }

    rtp_receive_packet(session, data, length);
}

static void handle_bwc_packet(Tox_Av *_Nonnull toxav, Tox_Av_Friend_Number friend_number, const uint8_t *_Nonnull data, size_t length)
{
    const ToxAVCall *call = call_get(toxav, friend_number);

    if (call == nullptr) {
        return;
    }

    BWController *bwc = bwc_controller_get(call);

    if (bwc == nullptr) {
        return;
    }

    bwc_handle_packet(bwc, data, length);
}

static void handle_audio_frame(Tox_Av_Friend_Number friend_number, const int16_t *_Nonnull pcm, size_t sample_count, uint8_t channels,
                               uint32_t sampling_rate, void *_Nullable user_data)
{
    ToxAVCall *call = (ToxAVCall *)user_data;
    pthread_mutex_lock(call->toxav_call_mutex);
    tox_av_audio_receive_frame_cb *acb = call->acb;
    void *acb_user_data = call->acb_user_data;
    pthread_mutex_unlock(call->toxav_call_mutex);

    if (acb != nullptr) {
        acb(call->av, friend_number, pcm, sample_count, channels, sampling_rate, acb_user_data);
    }
}

static void handle_video_frame(Tox_Av_Friend_Number friend_number, uint16_t width, uint16_t height,
                               const uint8_t *_Nonnull y, const uint8_t *_Nonnull u, const uint8_t *_Nonnull v,
                               int32_t ystride, int32_t ustride, int32_t vstride,
                               void *_Nullable user_data)
{
    ToxAVCall *call = (ToxAVCall *)user_data;
    pthread_mutex_lock(call->toxav_call_mutex);
    tox_av_video_receive_frame_cb *vcb = call->vcb;
    void *vcb_user_data = call->vcb_user_data;
    pthread_mutex_unlock(call->toxav_call_mutex);

    if (vcb != nullptr) {
        vcb(call->av, friend_number, width, height, y, u, v, ystride, ustride, vstride, vcb_user_data);
    }
}

static int callback_invite(void *_Nonnull object, MSICall *_Nonnull call);
static int callback_start(void *_Nonnull object, MSICall *_Nonnull call);
static int callback_end(void *_Nonnull object, MSICall *_Nonnull call);
static int callback_error(void *_Nonnull object, MSICall *_Nonnull call);
static int callback_capabilities(void *_Nonnull object, MSICall *_Nonnull call);

static bool audio_bit_rate_invalid(uint32_t bit_rate);
static bool video_bit_rate_invalid(uint32_t bit_rate);
static bool invoke_call_state_callback(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, uint32_t state);
static ToxAVCall *_Nullable call_new(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, Tox_Err_Av_Call *_Nullable error);
static ToxAVCall *_Nullable call_remove(Tox_Av *_Nonnull av, ToxAVCall *_Nullable call);
static bool call_prepare_transmission(ToxAVCall *_Nullable call);
static void call_kill_transmission(ToxAVCall *_Nullable call);

static ToxAVCall *call_get(Tox_Av *av, Tox_Av_Friend_Number friend_number)
{
    /* Assumes mutex locked */
    for (ToxAVCall *call = av->calls; call != nullptr; call = call->next) {
        if (call->friend_number == friend_number) {
            return call;
        }
    }

    return nullptr;
}

static RTPSession *rtp_session_get(ToxAVCall *call, int payload_type)
{
    if (call == nullptr) {
        return nullptr;
    }

    if (payload_type == RTP_TYPE_VIDEO) {
        return call->video_rtp;
    } else {
        return call->audio_rtp;
    }
}

static BWController *bwc_controller_get(const ToxAVCall *call)
{
    if (call == nullptr) {
        return nullptr;
    }

    return call->bwc;
}

/**
 * @brief initialize d with default values
 * @param d struct to be initialized, must not be nullptr
 */
static void init_decode_time_stats(DecodeTimeStats *_Nonnull d)
{
    assert(d != nullptr);
    d->count = 0;
    d->total = 0;
    d->average = 0;
    d->interval = IDLE_ITERATION_INTERVAL_MS;
}

static pthread_mutex_t *_Nullable recursive_mutex_new(const Memory *_Nonnull mem)
{
    pthread_mutex_t *mutex = (pthread_mutex_t *)mem_alloc(mem, sizeof(pthread_mutex_t));

    if (mutex != nullptr && create_recursive_mutex(mutex) != 0) {
        mem_delete(mem, mutex);
        return nullptr;
    }

    return mutex;
}

/** Frees what tox_av_new_testing made before its MSI session. */
static void tox_av_free(Tox_Av *_Nonnull av)
{
    mono_time_free(av->mem, av->toxav_mono_time);
    pthread_mutex_destroy(av->send_mutex);

    if (av->mutex != nullptr) {
        pthread_mutex_destroy(av->mutex);
        mem_delete(av->mem, av->mutex);
    }

    logger_kill(av->log);

    mem_delete(av->mem, av->connected);
    mem_delete(av->mem, av);
}

Tox_Av *tox_av_new(Tox_Err_Av_New *error)
{
    Tox_Err_Av_New_Testing testing_error;
    Tox_Av *av = tox_av_new_testing(os_memory(), nullptr, nullptr, &testing_error);

    if (error != nullptr) {
        *error = testing_error == TOX_ERR_AV_NEW_TESTING_OK ? TOX_ERR_AV_NEW_OK : TOX_ERR_AV_NEW_MALLOC;
    }

    return av;
}

Tox_Av *tox_av_new_testing(const Memory *mem, mono_time_current_time_cb *current_time,
                                     void *current_time_user_data, Tox_Err_Av_New_Testing *error)
{
    const MSICallbacks callbacks = {
        callback_invite,
        callback_start,
        callback_end,
        callback_error,
        callback_error, // peertimeout
        callback_capabilities,
    };

    Tox_Err_Av_New_Testing rc = TOX_ERR_AV_NEW_TESTING_OK;
    Tox_Av *av = nullptr;

    if (mem == nullptr) {
        rc = TOX_ERR_AV_NEW_TESTING_NULL;
        goto RETURN;
    }

    rc = TOX_ERR_AV_NEW_TESTING_MALLOC;
    av = (Tox_Av *)mem_alloc(mem, sizeof(Tox_Av));

    if (av == nullptr) {
        goto RETURN;
    }

    if (pthread_mutex_init(av->send_mutex, nullptr) != 0) {
        mem_delete(mem, av);
        av = nullptr;
        goto RETURN;
    }

    av->mem = mem;
    av->mutex = recursive_mutex_new(av->mem);

    if (av->mutex == nullptr) {
        goto RETURN;
    }

    av->log = logger_new(av->mem);

    if (av->log == nullptr) {
        goto RETURN;
    }

    av->toxav_mono_time = mono_time_new(av->mem, current_time, current_time_user_data);

    if (av->toxav_mono_time == nullptr) {
        goto RETURN;
    }

    av->msi = msi_new(av->log, msi_send_packet, av, &callbacks, av);

    if (av->msi == nullptr) {
        goto RETURN;
    }

    rc = TOX_ERR_AV_NEW_TESTING_OK;

    init_decode_time_stats(&av->audio_stats);
    init_decode_time_stats(&av->video_stats);

RETURN:
    if (error != nullptr) {
        *error = rc;
    }

    if (rc != TOX_ERR_AV_NEW_TESTING_OK && av != nullptr) {
        tox_av_free(av);
        av = nullptr;
    }

    return av;
}

void tox_av_kill(Tox_Av *av)
{
    if (av == nullptr) {
        return;
    }

    pthread_mutex_lock(av->mutex);

    /* To avoid possible deadlocks */
    while (av->msi != nullptr && msi_kill(av->log, av->msi) != 0) {
        pthread_mutex_unlock(av->mutex);
        pthread_mutex_lock(av->mutex);
    }

    /* Msi kill will hang up all calls so just clean these calls */
    if (av->calls != nullptr) {
        ToxAVCall *it = av->calls;

        while (it != nullptr) {
            call_kill_transmission(it);
            it->msi_call = nullptr; /* msi_kill() frees the call's msi_call handle; which causes #278 */
            it = call_remove(av, it);
        }
    }

    pthread_mutex_unlock(av->mutex);
    tox_av_free(av);
}

bool tox_av_receive_packet(Tox_Av *av, Tox_Av_Friend_Number friend_number, const uint8_t *data, uint32_t length,
                           Tox_Err_Av_Receive_Packet *error)
{
    pthread_mutex_lock(av->mutex);
    const bool connected = friend_is_connected(av, friend_number);
    pthread_mutex_unlock(av->mutex);

    if (error != nullptr) {
        *error = connected ? TOX_ERR_AV_RECEIVE_PACKET_OK : TOX_ERR_AV_RECEIVE_PACKET_FRIEND_NOT_FOUND;
    }

    if (!connected) {
        return false;
    }

    if (length == 0) {
        return true;
    }

    const uint8_t packet_id = data[0];
    switch (packet_id) {
        case MSI_PACKET_ID: {
            handle_msi_packet(av, friend_number, data, length);
            break;
        }
        case RTP_TYPE_AUDIO:
        case RTP_TYPE_VIDEO: {
            handle_rtp_packet(av, friend_number, data, length);
            break;
        }
        case BWC_PACKET_ID: {
            handle_bwc_packet(av, friend_number, data, length);
            break;
        }
        default:
            // Unknown packet
            break;
    }

    return true;
}

bool tox_av_friend_connection_status(Tox_Av *av, Tox_Av_Friend_Number friend_number, bool connected,
                                     Tox_Err_Av_Friend_Connection_Status *error)
{
    Tox_Err_Av_Friend_Connection_Status rc = TOX_ERR_AV_FRIEND_CONNECTION_STATUS_OK;

    pthread_mutex_lock(av->mutex);

    const uint32_t i = connected_index(av, friend_number);
    const bool known = i < av->connected_count && av->connected[i] == friend_number;

    if (connected && !known) {
        Tox_Av_Friend_Number *grown = (Tox_Av_Friend_Number *)mem_vrealloc(
                                          av->mem, av->connected, av->connected_count + 1, sizeof(Tox_Av_Friend_Number));

        if (grown == nullptr) {
            rc = TOX_ERR_AV_FRIEND_CONNECTION_STATUS_MALLOC;
        } else {
            memmove(grown + i + 1, grown + i, (av->connected_count - i) * sizeof(Tox_Av_Friend_Number));
            grown[i] = friend_number;
            av->connected = grown;
            ++av->connected_count;
        }
    } else if (!connected && known) {
        memmove(av->connected + i, av->connected + i + 1, (av->connected_count - i - 1) * sizeof(Tox_Av_Friend_Number));
        --av->connected_count;
    } else if (!connected) {
        rc = TOX_ERR_AV_FRIEND_CONNECTION_STATUS_FRIEND_NOT_FOUND;
    }

    pthread_mutex_unlock(av->mutex);

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_FRIEND_CONNECTION_STATUS_OK;
}

uint32_t tox_av_audio_iteration_interval(const Tox_Av *av)
{
    return av->calls != nullptr ? av->audio_stats.interval : IDLE_ITERATION_INTERVAL_MS;
}

uint32_t tox_av_video_iteration_interval(const Tox_Av *av)
{
    return av->calls != nullptr ? av->video_stats.interval : IDLE_ITERATION_INTERVAL_MS;
}

uint32_t tox_av_iteration_interval(const Tox_Av *av)
{
    return min_u32(tox_av_audio_iteration_interval(av),
                   tox_av_video_iteration_interval(av));
}

/**
 * @brief calc_interval Calculates the needed iteration interval based on previous decode times
 * @param mono_time Mono_Time struct to work on
 * @param stats Statistics to update
 * @param frame_time the duration of the current frame in ms
 * @param start_time the timestamp when decoding of this frame started
 */
static void calc_interval(const Mono_Time *_Nonnull mono_time, DecodeTimeStats *_Nonnull stats, int32_t frame_time, uint64_t start_time)
{
    stats->interval = frame_time < stats->average ? 0 : (frame_time - stats->average);
    stats->total += current_time_monotonic(mono_time) - start_time;

    ++stats->count;

    if (stats->count == 3) {
        /* NOTE: Magic Offset for precision */
        stats->average = stats->total / 3 + 5;
        stats->count = 0;
        stats->total = 0;
    }
}

/**
 * @brief common iterator function for audio and video calls
 * @param av pointer to Tox_Av structure of current instance
 * @param audio if true, iterate audio, video else
 */
static void iterate_common(Tox_Av *_Nonnull av, bool audio)
{
    pthread_mutex_lock(av->mutex);

    if (av->calls == nullptr) {
        pthread_mutex_unlock(av->mutex);
        return;
    }

    const Mono_Time *mono_time = av->toxav_mono_time;
    const uint64_t start = current_time_monotonic(mono_time);
    int32_t frame_time = IDLE_ITERATION_INTERVAL_MS;

    for (ToxAVCall *i = av->calls; i != nullptr; i = i->next) {
        const Tox_Av_Friend_Number fid = i->friend_number;
        const bool is_offline = !friend_is_connected(av, fid);

        pthread_mutex_lock(i->toxav_call_mutex);
        pthread_mutex_unlock(av->mutex);

        /* A call still ringing ends too, or it would stay forever. */
        if (is_offline) {
            pthread_mutex_unlock(i->toxav_call_mutex);
            msi_call_timeout(av->msi, av->log, fid);
            pthread_mutex_lock(av->mutex);
            break;
        }

        if (i->active && audio) {
            ac_iterate(i->audio);

            if ((i->msi_call->self_capabilities & MSI_CAP_R_AUDIO) != 0 &&
                    (i->msi_call->peer_capabilities & MSI_CAP_S_AUDIO) != 0) {
                frame_time = min_s32(ac_get_lp_frame_duration(i->audio), frame_time);
            }
        } else if (i->active) {
            vc_iterate(i->video);

            if ((i->msi_call->self_capabilities & MSI_CAP_R_VIDEO) != 0 &&
                    (i->msi_call->peer_capabilities & MSI_CAP_S_VIDEO) != 0) {
                pthread_mutex_lock(vc_get_queue_mutex(i->video));
                frame_time = min_s32(vc_get_lcfd(i->video), frame_time);
                pthread_mutex_unlock(vc_get_queue_mutex(i->video));
            }
        }

        pthread_mutex_unlock(i->toxav_call_mutex);
        pthread_mutex_lock(av->mutex);

        /* In case this call is popped from container stop iteration */
        if (call_get(av, fid) != i) {
            break;
        }
    }

    DecodeTimeStats *stats = audio ? &av->audio_stats : &av->video_stats;
    calc_interval(mono_time, stats, frame_time, start);

    pthread_mutex_unlock(av->mutex);
}

void tox_av_audio_iterate(Tox_Av *av)
{
    iterate_common(av, true);
}

void tox_av_video_iterate(Tox_Av *av)
{
    iterate_common(av, false);
}

void tox_av_iterate(Tox_Av *av)
{
    tox_av_audio_iterate(av);
    tox_av_video_iterate(av);
}

bool tox_av_call(Tox_Av *av, Tox_Av_Friend_Number friend_number, uint32_t audio_bit_rate, uint32_t video_bit_rate,
                 Tox_Err_Av_Call *error)
{
    Tox_Err_Av_Call rc = TOX_ERR_AV_CALL_OK;
    ToxAVCall *call;

    pthread_mutex_lock(av->mutex);

    if ((audio_bit_rate != 0 && audio_bit_rate_invalid(audio_bit_rate))
            || (video_bit_rate != 0 && video_bit_rate_invalid(video_bit_rate))) {
        rc = TOX_ERR_AV_CALL_INVALID_BIT_RATE;
        goto RETURN;
    }

    call = call_new(av, friend_number, &rc);

    if (call == nullptr) {
        goto RETURN;
    }

    call->audio_bit_rate = audio_bit_rate;
    call->video_bit_rate = video_bit_rate;

    call->previous_self_capabilities = MSI_CAP_R_AUDIO | MSI_CAP_R_VIDEO;

    call->previous_self_capabilities |= audio_bit_rate > 0 ? MSI_CAP_S_AUDIO : 0;
    call->previous_self_capabilities |= video_bit_rate > 0 ? MSI_CAP_S_VIDEO : 0;

    if (msi_invite(av->log, av->msi, &call->msi_call, friend_number, call->previous_self_capabilities) != 0) {
        call_remove(av, call);
        rc = TOX_ERR_AV_CALL_SYNC;
        goto RETURN;
    }

    call->msi_call->user_data = call;

RETURN:
    pthread_mutex_unlock(av->mutex);

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_CALL_OK;
}

void tox_av_callback_call(Tox_Av *av, tox_av_call_cb *callback, void *user_data)
{
    pthread_mutex_lock(av->mutex);
    av->ccb = callback;
    av->ccb_user_data = user_data;
    pthread_mutex_unlock(av->mutex);
}

bool tox_av_answer(Tox_Av *av, Tox_Av_Friend_Number friend_number, uint32_t audio_bit_rate, uint32_t video_bit_rate,
                   Tox_Err_Av_Answer *error)
{
    pthread_mutex_lock(av->mutex);

    Tox_Err_Av_Answer rc = TOX_ERR_AV_ANSWER_OK;
    ToxAVCall *call;

    if ((audio_bit_rate != 0 && audio_bit_rate_invalid(audio_bit_rate))
            || (video_bit_rate != 0 && video_bit_rate_invalid(video_bit_rate))
       ) {
        rc = TOX_ERR_AV_ANSWER_INVALID_BIT_RATE;
        goto RETURN;
    }

    call = call_get(av, friend_number);

    if (call == nullptr) {
        rc = friend_is_connected(av, friend_number) ? TOX_ERR_AV_ANSWER_FRIEND_NOT_CALLING : TOX_ERR_AV_ANSWER_FRIEND_NOT_FOUND;
        goto RETURN;
    }

    if (!call_prepare_transmission(call)) {
        rc = TOX_ERR_AV_ANSWER_CODEC_INITIALIZATION;
        goto RETURN;
    }

    call->audio_bit_rate = audio_bit_rate;
    call->video_bit_rate = video_bit_rate;

    call->previous_self_capabilities = MSI_CAP_R_AUDIO | MSI_CAP_R_VIDEO;

    call->previous_self_capabilities |= audio_bit_rate > 0 ? MSI_CAP_S_AUDIO : 0;
    call->previous_self_capabilities |= video_bit_rate > 0 ? MSI_CAP_S_VIDEO : 0;

    if (msi_answer(av->log, call->msi_call, call->previous_self_capabilities) != 0) {
        // Still ringing: answering again prepares it again.
        call_kill_transmission(call);
        rc = TOX_ERR_AV_ANSWER_SYNC;
    }

RETURN:
    pthread_mutex_unlock(av->mutex);

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_ANSWER_OK;
}

void tox_av_callback_call_state(Tox_Av *av, tox_av_call_state_cb *callback, void *user_data)
{
    pthread_mutex_lock(av->mutex);
    av->scb = callback;
    av->scb_user_data = user_data;
    pthread_mutex_unlock(av->mutex);
}

static Tox_Err_Av_Call_Control call_control_handle_resume(const ToxAVCall *_Nonnull call)
{
    /* Only act if paused and had media transfer active before */
    if (call->msi_call->self_capabilities != 0 || call->previous_self_capabilities == 0) {
        return TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
    }

    if (msi_change_capabilities(call->av->log, call->msi_call,
                                call->previous_self_capabilities) == -1) {
        return TOX_ERR_AV_CALL_CONTROL_SYNC;
    }

    rtp_allow_receiving_mark(call->audio_rtp);
    rtp_allow_receiving_mark(call->video_rtp);

    return TOX_ERR_AV_CALL_CONTROL_OK;
}
static Tox_Err_Av_Call_Control call_control_handle_pause(ToxAVCall *_Nonnull call)
{
    /* Only act if not already paused */
    if (call->msi_call->self_capabilities == 0) {
        return TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
    }

    call->previous_self_capabilities = call->msi_call->self_capabilities;

    if (msi_change_capabilities(call->av->log, call->msi_call, 0) == -1) {
        return TOX_ERR_AV_CALL_CONTROL_SYNC;
    }

    rtp_stop_receiving_mark(call->audio_rtp);
    rtp_stop_receiving_mark(call->video_rtp);

    return TOX_ERR_AV_CALL_CONTROL_OK;
}
static Tox_Err_Av_Call_Control call_control_handle_cancel(Tox_Av *_Nonnull av, ToxAVCall *_Nonnull call)
{
    /* Hang up */
    pthread_mutex_lock(call->toxav_call_mutex);

    if (msi_hangup(call->av->log, call->msi_call) != 0) {
        pthread_mutex_unlock(call->toxav_call_mutex);
        return TOX_ERR_AV_CALL_CONTROL_SYNC;
    }

    call->msi_call = nullptr;
    pthread_mutex_unlock(call->toxav_call_mutex);

    /* No matter the case, terminate the call */
    call_kill_transmission(call);
    call_remove(av, call);

    return TOX_ERR_AV_CALL_CONTROL_OK;
}
static Tox_Err_Av_Call_Control call_control_handle_mute_audio(const ToxAVCall *_Nonnull call)
{
    if ((call->msi_call->self_capabilities & MSI_CAP_R_AUDIO) == 0) {
        return TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
    }

    if (msi_change_capabilities(call->av->log, call->msi_call, call->
                                msi_call->self_capabilities ^ MSI_CAP_R_AUDIO) == -1) {
        return TOX_ERR_AV_CALL_CONTROL_SYNC;

    }

    rtp_stop_receiving_mark(call->audio_rtp);
    return TOX_ERR_AV_CALL_CONTROL_OK;
}
static Tox_Err_Av_Call_Control call_control_handle_unmute_audio(const ToxAVCall *_Nonnull call)
{
    if ((call->msi_call->self_capabilities & MSI_CAP_R_AUDIO) != 0) {
        return TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
    }

    if (msi_change_capabilities(call->av->log, call->msi_call, call->
                                msi_call->self_capabilities | MSI_CAP_R_AUDIO) == -1) {
        return TOX_ERR_AV_CALL_CONTROL_SYNC;
    }

    rtp_allow_receiving_mark(call->audio_rtp);
    return TOX_ERR_AV_CALL_CONTROL_OK;
}
static Tox_Err_Av_Call_Control call_control_handle_hide_video(const ToxAVCall *_Nonnull call)
{
    if ((call->msi_call->self_capabilities & MSI_CAP_R_VIDEO) == 0) {
        return TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
    }

    if (msi_change_capabilities(call->av->log, call->msi_call, call->
                                msi_call->self_capabilities ^ MSI_CAP_R_VIDEO) == -1) {
        return TOX_ERR_AV_CALL_CONTROL_SYNC;
    }

    rtp_stop_receiving_mark(call->video_rtp);
    return TOX_ERR_AV_CALL_CONTROL_OK;
}
static Tox_Err_Av_Call_Control call_control_handle_show_video(const ToxAVCall *_Nonnull call)
{
    if ((call->msi_call->self_capabilities & MSI_CAP_R_VIDEO) != 0) {
        return TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
    }

    if (msi_change_capabilities(call->av->log, call->msi_call, call->
                                msi_call->self_capabilities | MSI_CAP_R_VIDEO) == -1) {
        return TOX_ERR_AV_CALL_CONTROL_SYNC;
    }

    rtp_allow_receiving_mark(call->video_rtp);
    return TOX_ERR_AV_CALL_CONTROL_OK;
}
static Tox_Err_Av_Call_Control call_control_handle(Tox_Av *_Nonnull av, ToxAVCall *_Nonnull call, Tox_Av_Call_Control control)
{
    switch (control) {
        case TOX_AV_CALL_CONTROL_RESUME:
            return call_control_handle_resume(call);

        case TOX_AV_CALL_CONTROL_PAUSE:
            return call_control_handle_pause(call);

        case TOX_AV_CALL_CONTROL_CANCEL:
            return call_control_handle_cancel(av, call);

        case TOX_AV_CALL_CONTROL_MUTE_AUDIO:
            return call_control_handle_mute_audio(call);

        case TOX_AV_CALL_CONTROL_UNMUTE_AUDIO:
            return call_control_handle_unmute_audio(call);

        case TOX_AV_CALL_CONTROL_HIDE_VIDEO:
            return call_control_handle_hide_video(call);

        case TOX_AV_CALL_CONTROL_SHOW_VIDEO:
            return call_control_handle_show_video(call);
    }

    return TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION;
}
static Tox_Err_Av_Call_Control call_control(Tox_Av *_Nonnull av, Tox_Av_Friend_Number friend_number, Tox_Av_Call_Control control)
{
    ToxAVCall *call = call_get(av, friend_number);

    if (call == nullptr && !friend_is_connected(av, friend_number)) {
        return TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_FOUND;
    }

    if (call == nullptr || (!call->active && control != TOX_AV_CALL_CONTROL_CANCEL)) {
        return TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_IN_CALL;
    }

    return call_control_handle(av, call, control);
}
bool tox_av_call_control(Tox_Av *av, Tox_Av_Friend_Number friend_number, Tox_Av_Call_Control control, Tox_Err_Av_Call_Control *error)
{
    pthread_mutex_lock(av->mutex);

    const Tox_Err_Av_Call_Control rc = call_control(av, friend_number, control);

    pthread_mutex_unlock(av->mutex);

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_CALL_CONTROL_OK;
}

bool tox_av_audio_set_bit_rate(Tox_Av *av, Tox_Av_Friend_Number friend_number, uint32_t bit_rate,
                               Tox_Err_Av_Bit_Rate_Set *error)
{
    Tox_Err_Av_Bit_Rate_Set rc = TOX_ERR_AV_BIT_RATE_SET_OK;
    ToxAVCall *call;

    if (bit_rate > 0 && audio_bit_rate_invalid(bit_rate)) {
        rc = TOX_ERR_AV_BIT_RATE_SET_INVALID_BIT_RATE;
        goto RETURN;
    }

    pthread_mutex_lock(av->mutex);
    call = call_get(av, friend_number);

    if (call == nullptr && !friend_is_connected(av, friend_number)) {
        pthread_mutex_unlock(av->mutex);
        rc = TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_FOUND;
        goto RETURN;
    }

    if (call == nullptr || !call->active || call->msi_call->state != MSI_CALL_ACTIVE) {
        pthread_mutex_unlock(av->mutex);
        rc = TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_IN_CALL;
        goto RETURN;
    }

    LOGGER_DEBUG(av->log, "Setting new audio bitrate to: %u", bit_rate);

    if (call->audio_bit_rate == bit_rate) {
        LOGGER_DEBUG(av->log, "Audio bitrate already set to: %u", bit_rate);
    } else if (bit_rate == 0) {
        LOGGER_DEBUG(av->log, "Turned off audio sending");

        if (msi_change_capabilities(av->log, call->msi_call, call->msi_call->
                                    self_capabilities ^ MSI_CAP_S_AUDIO) != 0) {
            pthread_mutex_unlock(av->mutex);
            rc = TOX_ERR_AV_BIT_RATE_SET_SYNC;
            goto RETURN;
        }

        /* Audio sending is turned off; notify peer */
        call->audio_bit_rate = 0;
    } else {
        pthread_mutex_lock(call->toxav_call_mutex);

        if (call->audio_bit_rate == 0) {
            LOGGER_DEBUG(av->log, "Turned on audio sending");

            /* The audio has been turned off before this */
            if (msi_change_capabilities(av->log, call->msi_call, call->
                                        msi_call->self_capabilities | MSI_CAP_S_AUDIO) != 0) {
                pthread_mutex_unlock(call->toxav_call_mutex);
                pthread_mutex_unlock(av->mutex);
                rc = TOX_ERR_AV_BIT_RATE_SET_SYNC;
                goto RETURN;
            }
        } else {
            LOGGER_DEBUG(av->log, "Set new audio bit rate %u", bit_rate);
        }

        call->audio_bit_rate = bit_rate;
        pthread_mutex_unlock(call->toxav_call_mutex);
    }

    pthread_mutex_unlock(av->mutex);
RETURN:

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_BIT_RATE_SET_OK;
}

bool tox_av_video_set_bit_rate(Tox_Av *av, Tox_Av_Friend_Number friend_number, uint32_t bit_rate,
                               Tox_Err_Av_Bit_Rate_Set *error)
{
    Tox_Err_Av_Bit_Rate_Set rc = TOX_ERR_AV_BIT_RATE_SET_OK;
    ToxAVCall *call;

    if (bit_rate > 0 && video_bit_rate_invalid(bit_rate)) {
        rc = TOX_ERR_AV_BIT_RATE_SET_INVALID_BIT_RATE;
        goto RETURN;
    }

    pthread_mutex_lock(av->mutex);
    call = call_get(av, friend_number);

    if (call == nullptr && !friend_is_connected(av, friend_number)) {
        pthread_mutex_unlock(av->mutex);
        rc = TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_FOUND;
        goto RETURN;
    }

    if (call == nullptr || !call->active || call->msi_call->state != MSI_CALL_ACTIVE) {
        pthread_mutex_unlock(av->mutex);
        rc = TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_IN_CALL;
        goto RETURN;
    }

    LOGGER_DEBUG(av->log, "Setting new video bitrate to: %u", bit_rate);

    if (call->video_bit_rate == bit_rate) {
        LOGGER_DEBUG(av->log, "Video bitrate already set to: %u", bit_rate);
    } else if (bit_rate == 0) {
        LOGGER_DEBUG(av->log, "Turned off video sending");

        /* Video sending is turned off; notify peer */
        if (msi_change_capabilities(av->log, call->msi_call, call->msi_call->
                                    self_capabilities ^ MSI_CAP_S_VIDEO) != 0) {
            pthread_mutex_unlock(av->mutex);
            rc = TOX_ERR_AV_BIT_RATE_SET_SYNC;
            goto RETURN;
        }

        call->video_bit_rate = 0;
    } else {
        pthread_mutex_lock(call->toxav_call_mutex);

        if (call->video_bit_rate == 0) {
            LOGGER_DEBUG(av->log, "Turned on video sending");

            /* The video has been turned off before this */
            if (msi_change_capabilities(av->log, call->msi_call, call->
                                        msi_call->self_capabilities | MSI_CAP_S_VIDEO) != 0) {
                pthread_mutex_unlock(call->toxav_call_mutex);
                pthread_mutex_unlock(av->mutex);
                rc = TOX_ERR_AV_BIT_RATE_SET_SYNC;
                goto RETURN;
            }
        } else {
            LOGGER_DEBUG(av->log, "Set new video bit rate %u", bit_rate);
        }

        call->video_bit_rate = bit_rate;
        pthread_mutex_unlock(call->toxav_call_mutex);
    }

    pthread_mutex_unlock(av->mutex);
RETURN:

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_BIT_RATE_SET_OK;
}

void tox_av_callback_audio_bit_rate(Tox_Av *av, tox_av_audio_bit_rate_cb *callback, void *user_data)
{
    pthread_mutex_lock(av->mutex);
    av->abcb = callback;
    av->abcb_user_data = user_data;
    pthread_mutex_unlock(av->mutex);
}

void tox_av_callback_video_bit_rate(Tox_Av *av, tox_av_video_bit_rate_cb *callback, void *user_data)
{
    pthread_mutex_lock(av->mutex);
    av->vbcb = callback;
    av->vbcb_user_data = user_data;
    pthread_mutex_unlock(av->mutex);
}

bool tox_av_audio_send_frame(Tox_Av *av, Tox_Av_Friend_Number friend_number, const int16_t *pcm, uint32_t sample_count,
                             uint8_t channels, uint32_t sampling_rate, Tox_Err_Av_Send_Frame *error)
{
    Tox_Err_Av_Send_Frame rc = TOX_ERR_AV_SEND_FRAME_OK;
    ToxAVCall *call;

    if (pthread_mutex_trylock(av->mutex) != 0) {
        rc = TOX_ERR_AV_SEND_FRAME_SYNC;
        goto RETURN;
    }

    call = call_get(av, friend_number);

    if (call == nullptr && !friend_is_connected(av, friend_number)) {
        pthread_mutex_unlock(av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_FOUND;
        goto RETURN;
    }

    if (call == nullptr || !call->active || call->msi_call->state != MSI_CALL_ACTIVE) {
        pthread_mutex_unlock(av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL;
        goto RETURN;
    }

    if (call->audio_bit_rate == 0 ||
            (call->msi_call->self_capabilities & MSI_CAP_S_AUDIO) == 0 ||
            (call->msi_call->peer_capabilities & MSI_CAP_R_AUDIO) == 0) {
        pthread_mutex_unlock(av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_PAYLOAD_TYPE_DISABLED;
        goto RETURN;
    }

    pthread_mutex_lock(call->mutex_audio);
    pthread_mutex_unlock(av->mutex);

    if (pcm == nullptr) {
        pthread_mutex_unlock(call->mutex_audio);
        rc = TOX_ERR_AV_SEND_FRAME_NULL;
        goto RETURN;
    }

    if (channels > 2 || sample_count > AUDIO_MAX_BUFFER_SIZE_PCM16) {
        pthread_mutex_unlock(call->mutex_audio);
        rc = TOX_ERR_AV_SEND_FRAME_INVALID;
        goto RETURN;
    }

    {   /* Encode and send */
        if (ac_reconfigure_encoder(call->audio, call->audio_bit_rate * 1000, sampling_rate, channels) != 0) {
            pthread_mutex_unlock(call->mutex_audio);
            rc = TOX_ERR_AV_SEND_FRAME_INVALID;
            goto RETURN;
        }

        /* This is more than enough always */
        const size_t dest_size = sample_count + sizeof(sampling_rate);
        VLA(uint8_t, dest, dest_size);

        net_pack_u32(dest, sampling_rate);
        const int vrc = ac_encode(call->audio, pcm, sample_count,
                                  dest + sizeof(sampling_rate), dest_size - sizeof(sampling_rate));

        if (vrc < 0) {
            pthread_mutex_unlock(call->mutex_audio);
            rc = TOX_ERR_AV_SEND_FRAME_INVALID;
            goto RETURN;
        }

        if (rtp_send_data(av->log, call->audio_rtp, dest, vrc + sizeof(sampling_rate), false) != 0) {
            LOGGER_WARNING(av->log, "Failed to send audio packet");
            rc = TOX_ERR_AV_SEND_FRAME_RTP_FAILED;
        }
    }

    pthread_mutex_unlock(call->mutex_audio);

RETURN:

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_SEND_FRAME_OK;
}

static Tox_Err_Av_Send_Frame send_frames(const Tox_Av *_Nonnull av, ToxAVCall *_Nonnull call)
{
    uint8_t *data;
    uint32_t size;
    bool is_keyframe;

    while (vc_get_cx_data(call->video, &data, &size, &is_keyframe) != 0) {
        const int res = rtp_send_data(
                            av->log,
                            call->video_rtp,
                            data,
                            size,
                            is_keyframe);

        if (res < 0) {
            LOGGER_WARNING(av->log, "Could not send video frame");
            return TOX_ERR_AV_SEND_FRAME_RTP_FAILED;
        }
    }

    return TOX_ERR_AV_SEND_FRAME_OK;
}

bool tox_av_video_send_frame(Tox_Av *av, Tox_Av_Friend_Number friend_number, uint16_t width, uint16_t height,
                             const uint8_t *y, const uint8_t *u, const uint8_t *v, Tox_Err_Av_Send_Frame *error)
{
    Tox_Err_Av_Send_Frame rc = TOX_ERR_AV_SEND_FRAME_OK;
    ToxAVCall *call;

    int video_encode_flags = 0;

    if (pthread_mutex_trylock(av->mutex) != 0) {
        rc = TOX_ERR_AV_SEND_FRAME_SYNC;
        goto RETURN;
    }

    call = call_get(av, friend_number);

    if (call == nullptr && !friend_is_connected(av, friend_number)) {
        pthread_mutex_unlock(av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_FOUND;
        goto RETURN;
    }

    if (call == nullptr || !call->active || call->msi_call->state != MSI_CALL_ACTIVE) {
        pthread_mutex_unlock(av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL;
        goto RETURN;
    }

    if (call->video_bit_rate == 0 ||
            (call->msi_call->self_capabilities & MSI_CAP_S_VIDEO) == 0 ||
            (call->msi_call->peer_capabilities & MSI_CAP_R_VIDEO) == 0) {
        pthread_mutex_unlock(av->mutex);
        rc = TOX_ERR_AV_SEND_FRAME_PAYLOAD_TYPE_DISABLED;
        goto RETURN;
    }

    pthread_mutex_lock(call->mutex_video);
    pthread_mutex_unlock(av->mutex);

    if (y == nullptr || u == nullptr || v == nullptr) {
        pthread_mutex_unlock(call->mutex_video);
        rc = TOX_ERR_AV_SEND_FRAME_NULL;
        goto RETURN;
    }

    if (vc_reconfigure_encoder(call->video, call->video_bit_rate, width, height, -1) != 0) {
        pthread_mutex_unlock(call->mutex_video);
        rc = TOX_ERR_AV_SEND_FRAME_INVALID;
        goto RETURN;
    }

    // we start with I-frames (full frames) and then switch to normal mode later
    if (rtp_session_get_ssrc(call->video_rtp) < VIDEO_SEND_X_KEYFRAMES_FIRST) {
        // Key frame flag for first frames
        video_encode_flags = VC_EFLAG_FORCE_KF;
        LOGGER_DEBUG(av->log, "I_FRAME_FLAG:%u only-i-frame mode", rtp_session_get_ssrc(call->video_rtp));

        rtp_session_set_ssrc(call->video_rtp, rtp_session_get_ssrc(call->video_rtp) + 1);
    } else if (rtp_session_get_ssrc(call->video_rtp) == VIDEO_SEND_X_KEYFRAMES_FIRST) {
        // normal keyframe placement
        video_encode_flags = VC_EFLAG_NONE;
        LOGGER_DEBUG(av->log, "I_FRAME_FLAG:%u normal mode", rtp_session_get_ssrc(call->video_rtp));

        rtp_session_set_ssrc(call->video_rtp, rtp_session_get_ssrc(call->video_rtp) + 1);
    }

    if (vc_encode(call->video, width, height, y, u, v, video_encode_flags) != 0) {
        pthread_mutex_unlock(call->mutex_video);
        rc = TOX_ERR_AV_SEND_FRAME_INVALID;
        goto RETURN;
    }

    vc_increment_frame_counter(call->video);

    rc = send_frames(av, call);

    pthread_mutex_unlock(call->mutex_video);

RETURN:

    if (error != nullptr) {
        *error = rc;
    }

    return rc == TOX_ERR_AV_SEND_FRAME_OK;
}

void tox_av_callback_audio_receive_frame(Tox_Av *av, tox_av_audio_receive_frame_cb *callback, void *user_data)
{
    pthread_mutex_lock(av->mutex);
    av->acb = callback;
    av->acb_user_data = user_data;

    if (av->calls != nullptr) {
        for (ToxAVCall *i = av->calls; i != nullptr; i = i->next) {
            pthread_mutex_lock(i->toxav_call_mutex);
            i->acb = callback;
            i->acb_user_data = user_data;
            pthread_mutex_unlock(i->toxav_call_mutex);
        }
    }

    pthread_mutex_unlock(av->mutex);
}

void tox_av_callback_video_receive_frame(Tox_Av *av, tox_av_video_receive_frame_cb *callback, void *user_data)
{
    pthread_mutex_lock(av->mutex);
    av->vcb = callback;
    av->vcb_user_data = user_data;

    if (av->calls != nullptr) {
        for (ToxAVCall *i = av->calls; i != nullptr; i = i->next) {
            pthread_mutex_lock(i->toxav_call_mutex);
            i->vcb = callback;
            i->vcb_user_data = user_data;
            pthread_mutex_unlock(i->toxav_call_mutex);
        }
    }

    pthread_mutex_unlock(av->mutex);
}

/*******************************************************************************
 *
 * :: Internal
 *
 ******************************************************************************/
static void callback_bwc(BWController *bwc, Tox_Av_Friend_Number friend_number, float loss, void *user_data)
{
    /* Callback which is called when the internal measure mechanism reported packet loss.
     * We report suggested lowered bitrate to an app. If app is sending both audio and video,
     * we will report lowered bitrate for video only because in that case video probably
     * takes more than 90% bandwidth. Otherwise, we report lowered bitrate on audio.
     * The application may choose to disable video totally if the stream is too bad.
     */

    ToxAVCall *call = (ToxAVCall *)user_data;
    assert(call != nullptr);

    LOGGER_DEBUG(call->av->log, "Reported loss of %f%%", (double)loss * 100);

    /* if less than 10% data loss we do nothing! */
    if (loss < 0.1F) {
        return;
    }

    pthread_mutex_lock(call->av->mutex);

    if (call->video_bit_rate != 0) {
        if (call->av->vbcb == nullptr) {
            pthread_mutex_unlock(call->av->mutex);
            LOGGER_WARNING(call->av->log, "No callback to report loss on");
            return;
        }

        call->av->vbcb(call->av, friend_number,
                       call->video_bit_rate - (call->video_bit_rate * loss),
                       call->av->vbcb_user_data);
    } else if (call->audio_bit_rate != 0) {
        if (call->av->abcb == nullptr) {
            pthread_mutex_unlock(call->av->mutex);
            LOGGER_WARNING(call->av->log, "No callback to report loss on");
            return;
        }

        call->av->abcb(call->av, friend_number,
                       call->audio_bit_rate - (call->audio_bit_rate * loss),
                       call->av->abcb_user_data);
    }

    pthread_mutex_unlock(call->av->mutex);
}

static int callback_invite(void *object, MSICall *call)
{
    Tox_Av *toxav = (Tox_Av *)object;
    pthread_mutex_lock(toxav->mutex);

    ToxAVCall *av_call = call_new(toxav, call->friend_number, nullptr);

    if (av_call == nullptr) {
        LOGGER_WARNING(toxav->log, "Failed to initialize call...");
        pthread_mutex_unlock(toxav->mutex);
        return -1;
    }

    call->user_data = av_call;
    av_call->msi_call = call;

    if (toxav->ccb != nullptr) {
        toxav->ccb(toxav, call->friend_number, (call->peer_capabilities & MSI_CAP_S_AUDIO) != 0,
                   (call->peer_capabilities & MSI_CAP_S_VIDEO) != 0, toxav->ccb_user_data);
    } else {
        /* No handler to capture the call request, send failure */
        pthread_mutex_unlock(toxav->mutex);
        return -1;
    }

    pthread_mutex_unlock(toxav->mutex);
    return 0;
}

static void handle_call_error(Tox_Av *_Nonnull toxav, MSICall *_Nonnull call)
{
    invoke_call_state_callback(toxav, call->friend_number, TOX_AV_FRIEND_CALL_STATE_ERROR);

    if (call->user_data != nullptr) {
        call_kill_transmission((ToxAVCall *)call->user_data);
        call_remove(toxav, (ToxAVCall *)call->user_data);
    }
}

static int callback_start(void *object, MSICall *call)
{
    Tox_Av *toxav = (Tox_Av *)object;
    pthread_mutex_lock(toxav->mutex);

    ToxAVCall *av_call = call_get(toxav, call->friend_number);

    if (av_call == nullptr) {
        /* Should this ever happen? */
        pthread_mutex_unlock(toxav->mutex);
        return -1;
    }

    if (!call_prepare_transmission(av_call)) {
        handle_call_error(toxav, call);
        pthread_mutex_unlock(toxav->mutex);
        return -1;
    }

    if (!invoke_call_state_callback(toxav, call->friend_number, call->peer_capabilities)) {
        handle_call_error(toxav, call);
        pthread_mutex_unlock(toxav->mutex);
        return -1;
    }

    pthread_mutex_unlock(toxav->mutex);
    return 0;
}

static int callback_end(void *object, MSICall *call)
{
    Tox_Av *toxav = (Tox_Av *)object;
    pthread_mutex_lock(toxav->mutex);

    invoke_call_state_callback(toxav, call->friend_number, TOX_AV_FRIEND_CALL_STATE_FINISHED);

    if (call->user_data != nullptr) {
        call_kill_transmission((ToxAVCall *)call->user_data);
        call_remove(toxav, (ToxAVCall *)call->user_data);
    }

    pthread_mutex_unlock(toxav->mutex);
    return 0;
}

static int callback_error(void *object, MSICall *call)
{
    Tox_Av *toxav = (Tox_Av *)object;
    pthread_mutex_lock(toxav->mutex);

    handle_call_error(toxav, call);

    pthread_mutex_unlock(toxav->mutex);
    return 0;
}

static int callback_capabilities(void *object, MSICall *call)
{
    Tox_Av *toxav = (Tox_Av *)object;
    pthread_mutex_lock(toxav->mutex);

    ToxAVCall *av_call = (ToxAVCall *)call->user_data;

    if ((call->peer_capabilities & MSI_CAP_S_AUDIO) != 0) {
        rtp_allow_receiving_mark(av_call->audio_rtp);
    } else {
        rtp_stop_receiving_mark(av_call->audio_rtp);
    }

    if ((call->peer_capabilities & MSI_CAP_S_VIDEO) != 0) {
        rtp_allow_receiving_mark(av_call->video_rtp);
    } else {
        rtp_stop_receiving_mark(av_call->video_rtp);
    }

    invoke_call_state_callback(toxav, call->friend_number, call->peer_capabilities);

    pthread_mutex_unlock(toxav->mutex);
    return 0;
}

static bool audio_bit_rate_invalid(uint32_t bit_rate)
{
    /* Opus RFC 6716 section-2.1.1 dictates the following:
     * Opus supports all bit rates from 6 kbit/s to 510 kbit/s.
     */
    return bit_rate < 6 || bit_rate > 510;
}

static bool video_bit_rate_invalid(uint32_t bit_rate)
{
    /* Cap the target rate to 1000 Mbps to avoid some integer overflows in
     * target bandwidth calculations.
     * https://github.com/webmproject/libvpx/blob/027bbee30a0103b99d86327b48d29567fed11688/vp8/vp8_cx_iface.c#L350-L352
     */
    return bit_rate > 1000000;
}

static bool invoke_call_state_callback(Tox_Av *av, Tox_Av_Friend_Number friend_number, uint32_t state)
{
    if (av->scb != nullptr) {
        av->scb(av, friend_number, state, av->scb_user_data);
    } else {
        return false;
    }

    return true;
}

static ToxAVCall *call_new(Tox_Av *av, Tox_Av_Friend_Number friend_number, Tox_Err_Av_Call *error)
{
    /* Assumes mutex locked */
    Tox_Err_Av_Call rc = TOX_ERR_AV_CALL_OK;
    ToxAVCall *call = nullptr;

    if (!friend_is_connected(av, friend_number)) {
        rc = TOX_ERR_AV_CALL_FRIEND_NOT_FOUND;
        goto RETURN;
    }

    if (call_get(av, friend_number) != nullptr) {
        rc = TOX_ERR_AV_CALL_FRIEND_ALREADY_IN_CALL;
        goto RETURN;
    }

    call = (ToxAVCall *)calloc(1, sizeof(ToxAVCall));

    if (call == nullptr) {
        rc = TOX_ERR_AV_CALL_MALLOC;
        goto RETURN;
    }

    call->av = av;
    call->friend_number = friend_number;

    if (create_recursive_mutex(call->toxav_call_mutex) != 0) {
        free(call);
        call = nullptr;
        rc = TOX_ERR_AV_CALL_MALLOC;
        goto RETURN;
    }

    call->next = av->calls;

    if (av->calls != nullptr) {
        av->calls->prev = call;
    }

    av->calls = call;

RETURN:

    if (error != nullptr) {
        *error = rc;
    }

    return call;
}

static ToxAVCall *call_remove(Tox_Av *av, ToxAVCall *call)
{
    if (call == nullptr) {
        return nullptr;
    }

    ToxAVCall *prev = call->prev;
    ToxAVCall *next = call->next;

    /* Set av call in msi to NULL in order to know if call if ToxAVCall is
     * removed from the msi call.
     */
    if (call->msi_call != nullptr) {
        call->msi_call->user_data = nullptr;
    }

    pthread_mutex_destroy(call->toxav_call_mutex);
    free(call);

    if (prev != nullptr) {
        prev->next = next;
    } else {
        av->calls = next;
    }

    if (next != nullptr) {
        next->prev = prev;
    }

    return next;
}

static void call_kill_audio(ToxAVCall *_Nonnull call)
{
    pthread_mutex_lock(call->mutex_audio);
    rtp_kill(call->av->log, call->audio_rtp);
    ac_kill(call->audio);
    call->audio_rtp = nullptr;
    call->audio = nullptr;
    pthread_mutex_unlock(call->mutex_audio);
}

static void call_kill_video(ToxAVCall *_Nonnull call)
{
    pthread_mutex_lock(call->mutex_video);
    rtp_kill(call->av->log, call->video_rtp);
    vc_kill(call->video);
    call->video_rtp = nullptr;
    call->video = nullptr;
    pthread_mutex_unlock(call->mutex_video);
}

static bool call_prepare_transmission(ToxAVCall *call)
{
    /* Assumes mutex locked */

    if (call == nullptr) {
        return false;
    }

    Tox_Av *av = call->av;

    if (av->acb == nullptr && av->vcb == nullptr) {
        /* It makes no sense to have CSession without callbacks */
        return false;
    }

    if (call->active) {
        LOGGER_WARNING(av->log, "Call already active!");
        return true;
    }

    if (create_recursive_mutex(call->mutex_audio) != 0) {
        return false;
    }

    if (create_recursive_mutex(call->mutex_video) != 0) {
        goto FAILURE_2;
    }

    /* Prepare bwc */
    call->bwc = bwc_new(av->log, call->friend_number, callback_bwc, call, rtp_send_packet, call, av->toxav_mono_time);

    { /* Prepare audio */
        call->acb = av->acb;
        call->acb_user_data = av->acb_user_data;
        call->audio = ac_new(av->toxav_mono_time, av->log, call->friend_number, handle_audio_frame, call);

        if (call->audio == nullptr) {
            LOGGER_ERROR(av->log, "Failed to create audio codec session");
            goto FAILURE;
        }

        call->audio_rtp = rtp_new(av->log, RTP_TYPE_AUDIO, av->toxav_mono_time,
                                  rtp_send_packet, call,
                                  rtp_add_recv, rtp_add_lost, call->bwc,
                                  call->audio, ac_queue_message);

        if (call->audio_rtp == nullptr) {
            LOGGER_ERROR(av->log, "Failed to create audio rtp session");
            goto FAILURE;
        }
    }
    { /* Prepare video */
        call->vcb = av->vcb;
        call->vcb_user_data = av->vcb_user_data;
        call->video = vc_new(av->mem, av->log, av->toxav_mono_time, call->friend_number, handle_video_frame, call);

        if (call->video == nullptr) {
            LOGGER_ERROR(av->log, "Failed to create video codec session");
            goto FAILURE;
        }

        call->video_rtp = rtp_new(av->log, RTP_TYPE_VIDEO, av->toxav_mono_time,
                                  rtp_send_packet, call,
                                  rtp_add_recv, rtp_add_lost, call->bwc,
                                  call->video, vc_queue_message);

        if (call->video_rtp == nullptr) {
            LOGGER_ERROR(av->log, "Failed to create video rtp session");
            goto FAILURE;
        }
    }

    call->active = true;
    return true;

FAILURE:
    call_kill_audio(call);
    call_kill_video(call);
    bwc_kill(call->bwc);
    call->bwc = nullptr;
    pthread_mutex_destroy(call->mutex_video);
FAILURE_2:
    pthread_mutex_destroy(call->mutex_audio);
    return false;
}

static void call_kill_transmission(ToxAVCall *call)
{
    if (call == nullptr || !call->active) {
        return;
    }

    call->active = false;

    pthread_mutex_lock(call->toxav_call_mutex);
    pthread_mutex_unlock(call->toxav_call_mutex);

    call_kill_audio(call);
    call_kill_video(call);
    bwc_kill(call->bwc);
    call->bwc = nullptr;

    pthread_mutex_destroy(call->mutex_audio);
    pthread_mutex_destroy(call->mutex_video);
}

const char *tox_err_av_new_to_string(Tox_Err_Av_New value)
{
    switch (value) {
        case TOX_ERR_AV_NEW_OK:
            return "TOX_ERR_AV_NEW_OK";

        case TOX_ERR_AV_NEW_MALLOC:
            return "TOX_ERR_AV_NEW_MALLOC";
    }

    return "<invalid Tox_Err_Av_New>";
}

const char *tox_err_av_receive_packet_to_string(Tox_Err_Av_Receive_Packet value)
{
    switch (value) {
        case TOX_ERR_AV_RECEIVE_PACKET_OK:
            return "TOX_ERR_AV_RECEIVE_PACKET_OK";

        case TOX_ERR_AV_RECEIVE_PACKET_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_RECEIVE_PACKET_FRIEND_NOT_FOUND";
    }

    return "<invalid Tox_Err_Av_Receive_Packet>";
}

const char *tox_err_av_friend_connection_status_to_string(Tox_Err_Av_Friend_Connection_Status value)
{
    switch (value) {
        case TOX_ERR_AV_FRIEND_CONNECTION_STATUS_OK:
            return "TOX_ERR_AV_FRIEND_CONNECTION_STATUS_OK";

        case TOX_ERR_AV_FRIEND_CONNECTION_STATUS_MALLOC:
            return "TOX_ERR_AV_FRIEND_CONNECTION_STATUS_MALLOC";

        case TOX_ERR_AV_FRIEND_CONNECTION_STATUS_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_FRIEND_CONNECTION_STATUS_FRIEND_NOT_FOUND";
    }

    return "<invalid Tox_Err_Av_Friend_Connection_Status>";
}

const char *tox_err_av_call_to_string(Tox_Err_Av_Call value)
{
    switch (value) {
        case TOX_ERR_AV_CALL_OK:
            return "TOX_ERR_AV_CALL_OK";

        case TOX_ERR_AV_CALL_MALLOC:
            return "TOX_ERR_AV_CALL_MALLOC";

        case TOX_ERR_AV_CALL_SYNC:
            return "TOX_ERR_AV_CALL_SYNC";

        case TOX_ERR_AV_CALL_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_CALL_FRIEND_NOT_FOUND";

        case TOX_ERR_AV_CALL_FRIEND_ALREADY_IN_CALL:
            return "TOX_ERR_AV_CALL_FRIEND_ALREADY_IN_CALL";

        case TOX_ERR_AV_CALL_INVALID_BIT_RATE:
            return "TOX_ERR_AV_CALL_INVALID_BIT_RATE";
    }

    return "<invalid Tox_Err_Av_Call>";
}

const char *tox_err_av_answer_to_string(Tox_Err_Av_Answer value)
{
    switch (value) {
        case TOX_ERR_AV_ANSWER_OK:
            return "TOX_ERR_AV_ANSWER_OK";

        case TOX_ERR_AV_ANSWER_SYNC:
            return "TOX_ERR_AV_ANSWER_SYNC";

        case TOX_ERR_AV_ANSWER_CODEC_INITIALIZATION:
            return "TOX_ERR_AV_ANSWER_CODEC_INITIALIZATION";

        case TOX_ERR_AV_ANSWER_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_ANSWER_FRIEND_NOT_FOUND";

        case TOX_ERR_AV_ANSWER_FRIEND_NOT_CALLING:
            return "TOX_ERR_AV_ANSWER_FRIEND_NOT_CALLING";

        case TOX_ERR_AV_ANSWER_INVALID_BIT_RATE:
            return "TOX_ERR_AV_ANSWER_INVALID_BIT_RATE";
    }

    return "<invalid Tox_Err_Av_Answer>";
}

const char *tox_av_call_control_to_string(Tox_Av_Call_Control value)
{
    switch (value) {
        case TOX_AV_CALL_CONTROL_RESUME:
            return "TOX_AV_CALL_CONTROL_RESUME";

        case TOX_AV_CALL_CONTROL_PAUSE:
            return "TOX_AV_CALL_CONTROL_PAUSE";

        case TOX_AV_CALL_CONTROL_CANCEL:
            return "TOX_AV_CALL_CONTROL_CANCEL";

        case TOX_AV_CALL_CONTROL_MUTE_AUDIO:
            return "TOX_AV_CALL_CONTROL_MUTE_AUDIO";

        case TOX_AV_CALL_CONTROL_UNMUTE_AUDIO:
            return "TOX_AV_CALL_CONTROL_UNMUTE_AUDIO";

        case TOX_AV_CALL_CONTROL_HIDE_VIDEO:
            return "TOX_AV_CALL_CONTROL_HIDE_VIDEO";

        case TOX_AV_CALL_CONTROL_SHOW_VIDEO:
            return "TOX_AV_CALL_CONTROL_SHOW_VIDEO";
    }

    return "<invalid Tox_Av_Call_Control>";
}

const char *tox_err_av_call_control_to_string(Tox_Err_Av_Call_Control value)
{
    switch (value) {
        case TOX_ERR_AV_CALL_CONTROL_OK:
            return "TOX_ERR_AV_CALL_CONTROL_OK";

        case TOX_ERR_AV_CALL_CONTROL_SYNC:
            return "TOX_ERR_AV_CALL_CONTROL_SYNC";

        case TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_FOUND";

        case TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_IN_CALL:
            return "TOX_ERR_AV_CALL_CONTROL_FRIEND_NOT_IN_CALL";

        case TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION:
            return "TOX_ERR_AV_CALL_CONTROL_INVALID_TRANSITION";
    }

    return "<invalid Tox_Err_Av_Call_Control>";
}

const char *tox_err_av_bit_rate_set_to_string(Tox_Err_Av_Bit_Rate_Set value)
{
    switch (value) {
        case TOX_ERR_AV_BIT_RATE_SET_OK:
            return "TOX_ERR_AV_BIT_RATE_SET_OK";

        case TOX_ERR_AV_BIT_RATE_SET_SYNC:
            return "TOX_ERR_AV_BIT_RATE_SET_SYNC";

        case TOX_ERR_AV_BIT_RATE_SET_INVALID_BIT_RATE:
            return "TOX_ERR_AV_BIT_RATE_SET_INVALID_BIT_RATE";

        case TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_FOUND";

        case TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_IN_CALL:
            return "TOX_ERR_AV_BIT_RATE_SET_FRIEND_NOT_IN_CALL";
    }

    return "<invalid Tox_Err_Av_Bit_Rate_Set>";
}

const char *tox_err_av_send_frame_to_string(Tox_Err_Av_Send_Frame value)
{
    switch (value) {
        case TOX_ERR_AV_SEND_FRAME_OK:
            return "TOX_ERR_AV_SEND_FRAME_OK";

        case TOX_ERR_AV_SEND_FRAME_NULL:
            return "TOX_ERR_AV_SEND_FRAME_NULL";

        case TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_FOUND:
            return "TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_FOUND";

        case TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL:
            return "TOX_ERR_AV_SEND_FRAME_FRIEND_NOT_IN_CALL";

        case TOX_ERR_AV_SEND_FRAME_SYNC:
            return "TOX_ERR_AV_SEND_FRAME_SYNC";

        case TOX_ERR_AV_SEND_FRAME_INVALID:
            return "TOX_ERR_AV_SEND_FRAME_INVALID";

        case TOX_ERR_AV_SEND_FRAME_PAYLOAD_TYPE_DISABLED:
            return "TOX_ERR_AV_SEND_FRAME_PAYLOAD_TYPE_DISABLED";

        case TOX_ERR_AV_SEND_FRAME_RTP_FAILED:
            return "TOX_ERR_AV_SEND_FRAME_RTP_FAILED";
    }

    return "<invalid Tox_Err_Av_Send_Frame>";
}
