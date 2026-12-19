/* Tests that we connect to a friend who is already online soon after we start.
 * The friend search only needs working onion paths. It doesn't wait until we
 * are online.
 */

#include <stdio.h>

#include "framework/framework.h"

#define NUM_HELPERS 8
#define BOB_ONLINE_MS 120000
#define CONNECT_TIMEOUT_MS 7000

typedef struct {
    bool online;
} State;

static void alice_script(ToxNode *self, void *ctx)
{
    ToxScenario *s = tox_node_get_scenario(self);
    // Node order: the helpers, Alice, Bob.
    const State *bob = (const State *)tox_node_get_peer_ctx(tox_scenario_get_node(s, NUM_HELPERS + 1));

    // Alice is offline at first. She starts when Bob searches for her only
    // rarely.
    WAIT_UNTIL(bob->online);

    for (uint32_t i = 0; i < BOB_ONLINE_MS / TOX_SCENARIO_TICK_MS; ++i) {
        tox_scenario_yield(self);
    }

    tox_node_set_offline(self, false);
    const uint64_t started = tox_scenario_get_time(s);

    tox_node_wait_for_friend_connected(self, 0);
    const uint64_t took = tox_scenario_get_time(s) - started;
    tox_node_log(self, "Connected to Bob %u ms after we started", (unsigned)took);
    ck_assert_msg(took < CONNECT_TIMEOUT_MS, "took %u ms to connect", (unsigned)took);
}

static void bob_script(ToxNode *self, void *ctx)
{
    State *state = (State *)ctx;

    tox_node_wait_for_self_connected(self);
    state->online = true;
    tox_node_wait_for_friend_connected(self, 0);
}

static void helper_script(ToxNode *self, void *ctx)
{
    ToxScenario *s = tox_node_get_scenario(self);
    ToxNode *alice = tox_scenario_get_node(s, NUM_HELPERS);
    ToxNode *bob = tox_scenario_get_node(s, NUM_HELPERS + 1);

    WAIT_UNTIL(tox_node_is_finished(alice) && tox_node_is_finished(bob));
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 300000);

    struct Tox_Options *opts = tox_options_new(nullptr);
    tox_options_set_ipv6_enabled(opts, false);
    tox_options_set_local_discovery_enabled(opts, false);

    // Give Bob many nodes to ping. Searches slow down with each ping.
    ToxNode *helpers[NUM_HELPERS];

    for (uint32_t i = 0; i < NUM_HELPERS; ++i) {
        char alias[16];
        snprintf(alias, sizeof(alias), "Helper%u", (unsigned)i);
        helpers[i] = tox_scenario_add_node_ex(s, alias, helper_script, nullptr, 0, opts);

        if (i > 0) {
            tox_node_bootstrap(helpers[i], helpers[0]);
        }
    }

    State bob_state = {false};
    ToxNode *alice = tox_scenario_add_node_ex(s, "Alice", alice_script, nullptr, 0, opts);
    ToxNode *bob = tox_scenario_add_node_ex(s, "Bob", bob_script, &bob_state, sizeof(State), opts);
    tox_node_bootstrap(alice, helpers[0]);
    tox_node_bootstrap(bob, helpers[0]);

    tox_options_free(opts);
    tox_node_set_offline(alice, true);

    tox_node_friend_add(alice, bob);
    tox_node_friend_add(bob, alice);

    const ToxScenarioStatus res = tox_scenario_run(s);

    if (res != TOX_SCENARIO_DONE) {
        tox_scenario_log(s, "Test failed with status %u", res);
        return 1;
    }

    tox_scenario_free(s);
    return 0;
}

#undef CONNECT_TIMEOUT_MS
#undef BOB_ONLINE_MS
#undef NUM_HELPERS
