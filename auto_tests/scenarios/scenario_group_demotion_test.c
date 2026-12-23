#include "framework/framework.h"
#include <stdio.h>
#include <string.h>

#define NUM_PEERS 3

enum {
    FOUNDER,
    MODERATOR,
    MEMBER,
};

typedef struct {
    uint32_t group_number;
    bool created;
    uint8_t chat_id[TOX_GROUP_CHAT_ID_SIZE];
    // Our key in the group, so the others can tell which node joined.
    uint8_t public_key[TOX_GROUP_PEER_PUBLIC_KEY_SIZE];
    uint32_t peer_count;
    uint32_t peer_ids[NUM_PEERS];
} DemotionState;

static const DemotionState *state_of(ToxNode *self, uint32_t node)
{
    return (const DemotionState *)tox_node_get_peer_ctx(tox_scenario_get_node(tox_node_get_scenario(self), node));
}

static void on_group_peer_join(const Tox_Event_Group_Peer_Join *event, void *user_data)
{
    ToxNode *self = (ToxNode *)user_data;
    DemotionState *state = (DemotionState *)tox_node_get_script_ctx(self);
    const uint32_t group_number = tox_event_group_peer_join_get_group_number(event);
    const uint32_t peer_id = tox_event_group_peer_join_get_peer_id(event);
    uint8_t public_key[TOX_GROUP_PEER_PUBLIC_KEY_SIZE];
    ck_assert(tox_group_peer_get_public_key(tox_node_get_tox(self), group_number, peer_id, public_key, nullptr));

    for (uint32_t i = 0; i < NUM_PEERS; ++i) {
        if (memcmp(state_of(self, i)->public_key, public_key, TOX_GROUP_PEER_PUBLIC_KEY_SIZE) == 0) {
            state->peer_ids[i] = peer_id;
            ++state->peer_count;
        }
    }
}

static void set_role(ToxNode *self, uint32_t node, Tox_Group_Role role)
{
    const DemotionState *state = (const DemotionState *)tox_node_get_script_ctx(self);
    Tox_Err_Group_Set_Role err;
    tox_group_set_role(tox_node_get_tox(self), state->group_number, state->peer_ids[node], role, &err);
    ck_assert_msg(err == TOX_ERR_GROUP_SET_ROLE_OK, "set role: %s", tox_err_group_set_role_to_string(err));
}

static bool has_role(ToxNode *self, uint32_t node, Tox_Group_Role role)
{
    const DemotionState *state = (const DemotionState *)tox_node_get_script_ctx(self);
    const Tox *tox = tox_node_get_tox(self);
    return role == (node == tox_node_get_index(self)
                    ? tox_group_self_get_role(tox, state->group_number, nullptr)
                    : tox_group_peer_get_role(tox, state->group_number, state->peer_ids[node], nullptr));
}

static void peer_script(ToxNode *self, void *ctx)
{
    DemotionState *state = (DemotionState *)ctx;
    Tox *tox = tox_node_get_tox(self);
    const uint32_t index = tox_node_get_index(self);
    const char *name = tox_node_get_alias(self);
    tox_events_callback_group_peer_join(tox_node_get_dispatch(self), on_group_peer_join);
    tox_node_wait_for_self_connected(self);

    if (index == FOUNDER) {
        state->group_number = tox_group_new(tox, TOX_GROUP_PRIVACY_STATE_PUBLIC, (const uint8_t *)"demotion", 8,
                                            (const uint8_t *)name, strlen(name), nullptr);
        ck_assert(tox_group_get_chat_id(tox, state->group_number, state->chat_id, nullptr));
        state->created = true;
    } else {
        const DemotionState *founder = state_of(self, FOUNDER);
        WAIT_UNTIL(founder->created);
        state->group_number = tox_group_join(tox, founder->chat_id, (const uint8_t *)name, strlen(name), nullptr, 0, nullptr);
    }

    ck_assert(tox_group_self_get_public_key(tox, state->group_number, state->public_key, nullptr));
    WAIT_UNTIL(state->peer_count == NUM_PEERS - 1);
    tox_scenario_barrier_wait(self);

    if (index == FOUNDER) {
        set_role(self, MODERATOR, TOX_GROUP_ROLE_MODERATOR);
    }

    WAIT_UNTIL(has_role(self, MODERATOR, TOX_GROUP_ROLE_MODERATOR));
    tox_scenario_barrier_wait(self);

    // The moderator doesn't know about the demotion yet. Everyone must ignore the
    // new observer in the end.
    if (index == FOUNDER) {
        set_role(self, MODERATOR, TOX_GROUP_ROLE_USER);
    } else if (index == MODERATOR) {
        set_role(self, MEMBER, TOX_GROUP_ROLE_OBSERVER);
    }

    WAIT_UNTIL(has_role(self, MODERATOR, TOX_GROUP_ROLE_USER) && has_role(self, MEMBER, TOX_GROUP_ROLE_USER));
    tox_node_log(self, "Nobody is a moderator or observer");
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 120000);
    const char *const names[NUM_PEERS] = {"Founder", "Moderator", "Member"};
    DemotionState states[NUM_PEERS] = {{0}};
    ToxNode *nodes[NUM_PEERS];

    for (uint32_t i = 0; i < NUM_PEERS; ++i) {
        nodes[i] = tox_scenario_add_node(s, names[i], peer_script, &states[i], sizeof(DemotionState));
    }

    for (uint32_t i = 0; i < NUM_PEERS; ++i) {
        for (uint32_t j = 0; j < NUM_PEERS; ++j) {
            if (i != j) {
                tox_node_bootstrap(nodes[i], nodes[j]);
            }
        }
    }

    ck_assert(tox_scenario_run(s) == TOX_SCENARIO_DONE);
    tox_scenario_free(s);
    return 0;
}

#undef NUM_PEERS
