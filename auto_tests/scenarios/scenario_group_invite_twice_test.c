#include "framework/framework.h"
#include <stdio.h>
#include <string.h>

#define INVITES 2

typedef struct {
    uint32_t group_number;
    bool peer_joined;
    uint32_t invites;
    uint8_t invite_data[TOX_GROUP_CHAT_ID_SIZE + TOX_PUBLIC_KEY_SIZE];
} InviteState;

static void on_group_invite(const Tox_Event_Group_Invite *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    InviteState *state = (InviteState *)tox_node_get_script_ctx(self);
    ck_assert(tox_event_group_invite_get_friend_number(event) == 0);
    ck_assert(tox_event_group_invite_get_invite_data_length(event) == sizeof(state->invite_data));
    memcpy(state->invite_data, tox_event_group_invite_get_invite_data(event), sizeof(state->invite_data));
    ++state->invites;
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
}

static void bob_script(ToxNode *self, void *ctx)
{
    const InviteState *state = (const InviteState *)ctx;
    Tox_Dispatch *dispatch = tox_node_get_dispatch(self);
    tox_events_callback_group_invite(dispatch, on_group_invite);
    tox_events_callback_group_peer_join(dispatch, on_group_peer_join);

    WAIT_UNTIL(tox_node_is_self_connected(self));
    // We don't get invites for a group we're in, so wait for both before accepting.
    WAIT_UNTIL(state->invites == INVITES);

    Tox *tox = tox_node_get_tox(self);
    uint32_t groups[INVITES];
    for (uint32_t i = 0; i < INVITES; ++i) {
        Tox_Err_Group_Invite_Accept err;
        groups[i] = tox_group_invite_accept(tox, 0, state->invite_data, sizeof(state->invite_data),
                                            (const uint8_t *)"Bob", 3, nullptr, 0, &err);
        ck_assert(err == TOX_ERR_GROUP_INVITE_ACCEPT_OK);
    }

    // Both invites are for one group. Bob must be in it once.
    ck_assert_msg(groups[1] == groups[0], "second invite made group %u, first was %u", groups[1], groups[0]);
    WAIT_UNTIL(state->peer_joined);
    ck_assert(tox_group_get_group_list_size(tox) == 1);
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
