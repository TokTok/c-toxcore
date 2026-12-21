#include "framework/framework.h"
#include <stdio.h>

#define INVITES 2

typedef struct {
    uint32_t group_number;
    bool peer_joined;
    uint32_t accepted;
    uint32_t accepted_groups[INVITES];
} InviteState;

static void on_group_invite(const Tox_Event_Group_Invite *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    InviteState *state = (InviteState *)tox_node_get_script_ctx(self);
    ck_assert(state->accepted < INVITES);
    const uint32_t friend_number = tox_event_group_invite_get_friend_number(event);
    const uint8_t *data = tox_event_group_invite_get_invite_data(event);
    const size_t length = tox_event_group_invite_get_invite_data_length(event);
    Tox_Err_Group_Invite_Accept err;
    const uint32_t group_number = tox_group_invite_accept(tox_node_get_tox(self), friend_number, data, length,
                                  (const uint8_t *)"Bob", 3, nullptr, 0, &err);
    ck_assert(err == TOX_ERR_GROUP_INVITE_ACCEPT_OK);
    state->accepted_groups[state->accepted] = group_number;
    ++state->accepted;
}

static void on_group_peer_join(const Tox_Event_Group_Peer_Join *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    InviteState *state = (InviteState *)tox_node_get_script_ctx(self);
    state->peer_joined = true;
}

static void alice_script(ToxNode *self, void *ctx)
{
    InviteState *state = (InviteState *)ctx;
    Tox *tox = tox_node_get_tox(self);
    tox_events_callback_group_peer_join(tox_node_get_dispatch(self), on_group_peer_join);

    WAIT_UNTIL(tox_node_is_self_connected(self));
    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));

    Tox_Err_Group_New err_new;
    state->group_number = tox_group_new(tox, TOX_GROUP_PRIVACY_STATE_PRIVATE, (const uint8_t *)"twice", 5,
                                        (const uint8_t *)"Alice", 5, &err_new);
    ck_assert(err_new == TOX_ERR_GROUP_NEW_OK);

    // Send both invites before Bob joins.
    for (uint32_t i = 0; i < INVITES; ++i) {
        ck_assert(tox_group_invite_friend(tox, state->group_number, 0, nullptr));
    }

    WAIT_UNTIL(state->peer_joined);

    const ToxNode *bob = tox_scenario_get_node(tox_node_get_scenario(self), 1);
    const InviteState *bob_state = (const InviteState *)tox_node_get_peer_ctx(bob);
    WAIT_UNTIL(bob_state->accepted == INVITES);
}

static void bob_script(ToxNode *self, void *ctx)
{
    const InviteState *state = (const InviteState *)ctx;
    Tox_Dispatch *dispatch = tox_node_get_dispatch(self);
    tox_events_callback_group_invite(dispatch, on_group_invite);
    tox_events_callback_group_peer_join(dispatch, on_group_peer_join);

    WAIT_UNTIL(tox_node_is_self_connected(self));
    WAIT_UNTIL(state->accepted == INVITES && state->peer_joined);

    // Both invites are for one group. Bob must be in it once.
    ck_assert_msg(state->accepted_groups[1] == state->accepted_groups[0],
                  "second invite made group %u, first was %u", state->accepted_groups[1],
                  state->accepted_groups[0]);
    ck_assert(tox_group_get_group_list_size(tox_node_get_tox(self)) == 1);
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 60000);
    InviteState alice_state = {0};
    InviteState bob_state = {0};

    ToxNode *alice = tox_scenario_add_node(s, "Alice", alice_script, &alice_state, sizeof(InviteState));
    ToxNode *bob = tox_scenario_add_node(s, "Bob", bob_script, &bob_state, sizeof(InviteState));

    tox_node_friend_add(alice, bob);
    tox_node_friend_add(bob, alice);
    tox_node_bootstrap(alice, bob);
    tox_node_bootstrap(bob, alice);

    ck_assert(tox_scenario_run(s) == TOX_SCENARIO_DONE);
    tox_scenario_free(s);
    return 0;
}

#undef INVITES
