#include "framework/framework.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define PART_MESSAGE "bye"
#define PART_MESSAGE_LEN (sizeof(PART_MESSAGE) - 1)
#define RELAY_TCP_PORT 33812

typedef struct {
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    uint32_t group_number;
    bool peer_joined;
    bool peer_quit;
} State;

static void on_group_peer_join(const Tox_Event_Group_Peer_Join *event, void *user_data)
{
    (void)event;
    ToxNode *self = (ToxNode *)user_data;
    State *state = (State *)tox_node_get_script_ctx(self);
    state->peer_joined = true;
}

static void on_group_peer_exit(const Tox_Event_Group_Peer_Exit *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    State *state = (State *)tox_node_get_script_ctx(self);

    const Tox_Group_Exit_Type type = tox_event_group_peer_exit_get_exit_type(event);
    const uint8_t *part_message = tox_event_group_peer_exit_get_part_message(event);
    const size_t length = tox_event_group_peer_exit_get_part_message_length(event);
    tox_node_log(self, "Peer left: %s", tox_group_exit_type_to_string(type));

    state->peer_quit = type == TOX_GROUP_EXIT_TYPE_QUIT && length == PART_MESSAGE_LEN
                       && memcmp(part_message, PART_MESSAGE, length) == 0;
}

static void alice_script(ToxNode *self, void *ctx)
{
    State *state = (State *)ctx;
    Tox *tox = tox_node_get_tox(self);

    tox_events_callback_group_peer_exit(tox_node_get_dispatch(self), on_group_peer_exit);

    Tox_Err_Group_New new_err;
    state->group_number = tox_group_new(tox, TOX_GROUP_PRIVACY_STATE_PUBLIC, (const uint8_t *)"test", 4,
                                        (const uint8_t *)"alice", 5, &new_err);
    ck_assert(new_err == TOX_ERR_GROUP_NEW_OK);

    Tox_Err_Group_State_Query id_err;
    tox_group_get_chat_id(tox, state->group_number, state->chat_id, &id_err);
    ck_assert(id_err == TOX_ERR_GROUP_STATE_QUERY_OK);

    tox_scenario_barrier_wait(self); // Barrier 1: chat_id is ready for Bob

    WAIT_UNTIL(state->peer_quit);
    ck_assert_msg(state->peer_quit, "Bob's part message never arrived");
}

static void bob_script(ToxNode *self, void *ctx)
{
    State *state = (State *)ctx;
    Tox *tox = tox_node_get_tox(self);

    tox_events_callback_group_peer_join(tox_node_get_dispatch(self), on_group_peer_join);

    WAIT_UNTIL(tox_node_get_connection_status(self) == TOX_CONNECTION_TCP);

    tox_scenario_barrier_wait(self); // Barrier 1: Alice has chat_id

    ToxScenario *s = tox_node_get_scenario(self);
    const State *alice_state = (const State *)tox_node_get_script_ctx(tox_scenario_get_node(s, 0));

    Tox_Err_Group_Join jerr;
    state->group_number = tox_group_join(tox, alice_state->chat_id, (const uint8_t *)"bob", 3, nullptr, 0, &jerr);
    ck_assert(jerr == TOX_ERR_GROUP_JOIN_OK);

    // Leave as soon as Alice is there.
    WAIT_UNTIL(state->peer_joined);
    ck_assert(state->peer_joined);

    Tox_Err_Group_Leave err_leave;
    tox_group_leave(tox, state->group_number, (const uint8_t *)PART_MESSAGE, PART_MESSAGE_LEN, &err_leave);
    ck_assert(err_leave == TOX_ERR_GROUP_LEAVE_OK);

    // Leaving takes the group away at once. Alice may not have acked yet.
    ck_assert(tox_group_get_group_list_size(tox) == 0);
}

static void relay_script(ToxNode *self, void *ctx)
{
    (void)ctx;
    tox_scenario_barrier_wait(self); // Barrier 1
}

int main(int argc, char **argv)
{
    ToxScenario *s = tox_scenario_new(argc, argv, 60000);

    struct Tox_Options *options_alice = tox_options_new(nullptr);
    tox_options_set_udp_enabled(options_alice, false);

    struct Tox_Options *options_bob = tox_options_new(nullptr);
    tox_options_set_udp_enabled(options_bob, false);

    struct Tox_Options *options_relay = tox_options_new(nullptr);
    tox_options_set_tcp_port(options_relay, RELAY_TCP_PORT);

    State *alice_state = (State *)calloc(1, sizeof(State));
    State *bob_state = (State *)calloc(1, sizeof(State));

    ToxNode *alice = tox_scenario_add_node_ex(s, "Alice", alice_script, alice_state, sizeof(State), options_alice);
    ToxNode *bob = tox_scenario_add_node_ex(s, "Bob", bob_script, bob_state, sizeof(State), options_bob);
    ToxNode *relay = tox_scenario_add_node_ex(s, "Relay", relay_script, nullptr, 0, options_relay);

    tox_options_free(options_alice);
    tox_options_free(options_bob);
    tox_options_free(options_relay);

    if (!alice || !bob || !relay) {
        fprintf(stderr, "Failed to create nodes\n");
        return 1;
    }

    uint8_t relay_dht_id[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(tox_node_get_tox(relay), relay_dht_id);

    const uint16_t relay_tcp_port = tox_self_get_tcp_port(tox_node_get_tox(relay), nullptr);

    Tox_Err_Bootstrap berr;
    tox_add_tcp_relay(tox_node_get_tox(alice), "127.0.0.1", relay_tcp_port, relay_dht_id, &berr);
    tox_add_tcp_relay(tox_node_get_tox(bob), "127.0.0.1", relay_tcp_port, relay_dht_id, &berr);

    tox_node_bootstrap(alice, relay);
    tox_node_bootstrap(bob, relay);

    ToxScenarioStatus res = tox_scenario_run(s);
    tox_scenario_free(s);
    free(alice_state);
    free(bob_state);

    return (res == TOX_SCENARIO_DONE) ? 0 : 1;
}

#undef RELAY_TCP_PORT
#undef PART_MESSAGE_LEN
#undef PART_MESSAGE
