// Message numbers in a conference only count upwards. We show each message once.
#include "framework/framework.h"
#include <stdio.h>
#include <string.h>

#include "../../toxcore/tox_private.h"

typedef struct {
    uint32_t peers;
    uint32_t a_seen;
    uint32_t b_seen;
    bool done;
} State;

static void on_conference_invite(const Tox_Event_Conference_Invite *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    Tox_Err_Conference_Join err;
    tox_conference_join(tox_node_get_tox(self),
                        tox_event_conference_invite_get_friend_number(event),
                        tox_event_conference_invite_get_cookie(event),
                        tox_event_conference_invite_get_cookie_length(event), &err);
    ck_assert(err == TOX_ERR_CONFERENCE_JOIN_OK);
}

static void on_peer_list_changed(const Tox_Event_Conference_Peer_List_Changed *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    State *state = (State *)tox_node_get_script_ctx(self);
    state->peers = tox_conference_peer_count(tox_node_get_tox(self),
                   tox_event_conference_peer_list_changed_get_conference_number(event), nullptr);
}

static void on_conference_message(const Tox_Event_Conference_Message *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    State *state = (State *)tox_node_get_script_ctx(self);
    const uint8_t *msg = tox_event_conference_message_get_message(event);
    const uint32_t len = tox_event_conference_message_get_message_length(event);

    if (len == 4 && memcmp(msg, "msgA", 4) == 0) {
        ++state->a_seen;
    } else if (len == 4 && memcmp(msg, "msgB", 4) == 0) {
        ++state->b_seen;
    }
}

static void on_lossless_packet(const Tox_Event_Friend_Lossless_Packet *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    State *state = (State *)tox_node_get_script_ctx(self);
    const uint8_t *data = tox_event_friend_lossless_packet_get_data(event);
    const uint32_t len = tox_event_friend_lossless_packet_get_data_length(event);

    // Lossless packets arrive in order, so we've handled all messages by now.
    if (len == 5 && memcmp(data, "\xa0" "done", 5) == 0) {
        state->done = true;
    }
}

// Send a message with the given number. `tox_conference_send_message` chooses its
// own.
static void send_message(ToxNode *self, uint32_t number, const char *text)
{
    uint8_t packet[1 + sizeof(uint16_t) * 2 + sizeof(uint32_t) + 1 + 4];
    packet[0] = 99;  // PACKET_ID_MESSAGE_CONFERENCE
    // Alice is in one conference. Its number is 0.
    packet[1] = 0;
    packet[2] = 0;
    // The founder of a conference is peer 0.
    packet[3] = 0;
    packet[4] = 0;
    packet[5] = (uint8_t)(number >> 24);
    packet[6] = (uint8_t)(number >> 16);
    packet[7] = (uint8_t)(number >> 8);
    packet[8] = (uint8_t)number;
    packet[9] = 64;  // PACKET_ID_MESSAGE
    memcpy(packet + 10, text, 4);
    ck_assert(tox_friend_send_lossless_packet_any_id(tox_node_get_tox(self), 0, packet, sizeof(packet), nullptr));
}

static void alice_script(ToxNode *self, void *ctx)
{
    const State *state = (const State *)ctx;
    tox_events_callback_conference_invite(tox_node_get_dispatch(self), on_conference_invite);
    tox_events_callback_conference_peer_list_changed(tox_node_get_dispatch(self), on_peer_list_changed);
    tox_events_callback_conference_message(tox_node_get_dispatch(self), on_conference_message);
    tox_events_callback_friend_lossless_packet(tox_node_get_dispatch(self), on_lossless_packet);

    WAIT_UNTIL(state->done);
    ck_assert(state->a_seen == 1);
    ck_assert(state->b_seen == 1);
}

static void bob_script(ToxNode *self, void *ctx)
{
    (void)ctx;
    Tox *tox = tox_node_get_tox(self);
    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));

    const uint32_t conference = tox_conference_new(tox, nullptr);
    ck_assert(conference != UINT32_MAX);
    ck_assert(tox_conference_invite(tox, 0, conference, nullptr));

    const ToxNode *alice = tox_scenario_get_node(tox_node_get_scenario(self), 0);
    const State *alice_view = (const State *)tox_node_get_peer_ctx(alice);
    WAIT_UNTIL(alice_view->peers == 2);

    // Bob's messages so far have lower numbers than these.
    const uint32_t a = 1000;
    const uint32_t b = 1000 + (UINT32_C(1) << 31);
    send_message(self, a, "msgA");
    send_message(self, b, "msgB");
    send_message(self, a, "msgA");
    send_message(self, b, "msgB");

    ck_assert(tox_friend_send_lossless_packet(tox, 0, (const uint8_t *)"\xa0" "done", 5, nullptr));
    WAIT_UNTIL(alice_view->done);
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 60000);
    State s1 = {0}, s2 = {0};

    ToxNode *alice = tox_scenario_add_node(s, "Alice", alice_script, &s1, sizeof(State));
    ToxNode *bob = tox_scenario_add_node(s, "Bob", bob_script, &s2, sizeof(State));

    tox_node_friend_add(bob, alice);
    tox_node_friend_add(alice, bob);

    tox_node_bootstrap(bob, alice);

    ToxScenarioStatus res = tox_scenario_run(s);
    if (res != TOX_SCENARIO_DONE) {
        tox_scenario_log(s, "Test failed with status %u", res);
        return 1;
    }

    tox_scenario_free(s);
    return 0;
}
