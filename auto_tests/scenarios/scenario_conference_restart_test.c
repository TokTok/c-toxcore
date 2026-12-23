#include "framework/framework.h"

typedef struct {
    bool joined;
    bool received;
} State;

static void on_conference_invite(const Tox_Event_Conference_Invite *event, void *user_data)
{
    const ToxNode *self = (const ToxNode *)user_data;
    tox_conference_join(tox_node_get_tox(self), tox_event_conference_invite_get_friend_number(event),
                        tox_event_conference_invite_get_cookie(event),
                        tox_event_conference_invite_get_cookie_length(event), nullptr);
}

static void on_conference_message(const Tox_Event_Conference_Message *event, void *user_data)
{
    const ToxNode *self = (const ToxNode *)user_data;
    State *state = (State *)tox_node_get_script_ctx(self);
    state->received = true;
}

static void bob_script(ToxNode *self, void *ctx)
{
    Tox *tox = tox_node_get_tox(self);
    ToxNode *alice = tox_scenario_get_node(tox_node_get_scenario(self), 1);
    ToxNode *charlie = tox_scenario_get_node(tox_node_get_scenario(self), 2);

    tox_conference_new(tox, nullptr);
    tox_node_wait_for_friend_connected(self, 1);
    tox_conference_invite(tox, 1, 0, nullptr);
    WAIT_UNTIL(tox_node_get_conference_peer_count(self, 0) == 2);
    tox_node_wait_for_friend_connected(self, 0);
    tox_conference_invite(tox, 0, 0, nullptr);
    tox_scenario_barrier_wait(self);

    // Dave joins while Alice is away. Charlie is still in our peer list and comes before Dave.
    WAIT_UNTIL(tox_node_is_offline(alice) && tox_node_is_offline(charlie));
    tox_node_wait_for_friend_connected(self, 2);
    tox_conference_invite(tox, 2, 0, nullptr);
    WAIT_UNTIL(tox_node_is_finished(alice));
}

static void alice_script(ToxNode *self, void *ctx)
{
    State *state = (State *)ctx;
    const State *dave = (const State *)tox_node_get_peer_ctx(tox_scenario_get_node(tox_node_get_scenario(self), 3));

    tox_events_callback_conference_invite(tox_node_get_dispatch(self), on_conference_invite);
    WAIT_UNTIL(tox_node_get_conference_peer_count(self, 0) == 3);
    tox_scenario_barrier_wait(self);
    tox_node_reload(self);
    tox_node_set_offline(self, true);

    tox_events_callback_conference_message(tox_node_get_dispatch(self), on_conference_message);
    WAIT_UNTIL(dave->joined);
    tox_node_set_offline(self, false);
    WAIT_UNTIL(tox_node_get_conference_peer_count(self, 0) >= 2);
    state->joined = true;
    WAIT_UNTIL(state->received);
}

static void charlie_script(ToxNode *self, void *ctx)
{
    const ToxNode *alice = tox_scenario_get_node(tox_node_get_scenario(self), 1);

    tox_events_callback_conference_invite(tox_node_get_dispatch(self), on_conference_invite);
    WAIT_UNTIL(tox_node_get_conference_peer_count(self, 0) == 3);
    tox_scenario_barrier_wait(self);
    tox_node_set_offline(self, true);
    WAIT_UNTIL(tox_node_is_finished(alice));
}

static void dave_script(ToxNode *self, void *ctx)
{
    State *state = (State *)ctx;
    const State *alice = (const State *)tox_node_get_peer_ctx(tox_scenario_get_node(tox_node_get_scenario(self), 1));

    tox_events_callback_conference_invite(tox_node_get_dispatch(self), on_conference_invite);
    tox_scenario_barrier_wait(self);
    WAIT_UNTIL(tox_node_get_conference_peer_count(self, 0) >= 3);
    state->joined = true;
    WAIT_UNTIL(alice->joined);

    // Alice is back. Give her some time to get the peer list.
    for (int i = 0; i < 40; ++i) {
        tox_scenario_yield(self);
    }

    tox_conference_send_message(tox_node_get_tox(self), 0, TOX_MESSAGE_TYPE_NORMAL, (const uint8_t *)"hi", 2, nullptr);
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 120000);
    State alice = {false};
    State dave = {false};

    ToxNode *bob = tox_scenario_add_node(s, "Bob", bob_script, nullptr, 0);
    ToxNode *const others[] = {
        tox_scenario_add_node(s, "Alice", alice_script, &alice, sizeof(State)),
        tox_scenario_add_node(s, "Charlie", charlie_script, nullptr, 0),
        tox_scenario_add_node(s, "Dave", dave_script, &dave, sizeof(State)),
    };

    for (int i = 0; i < 3; ++i) {
        tox_node_bootstrap(others[i], bob);
        tox_node_friend_add(bob, others[i]);
        tox_node_friend_add(others[i], bob);
    }

    const ToxScenarioStatus res = tox_scenario_run(s);
    tox_scenario_free(s);
    return res == TOX_SCENARIO_DONE ? 0 : 1;
}
