/* Restart Bob from the save data on another port. Then check that Bob and
 * Alice connect again soon, although Bob has a new DHT key and address.
 */

#include <stdio.h>

#include "framework/framework.h"

#define NUM_HELPERS 8
#define RECONNECT_TIMEOUT_MS 12000

static void alice_script(ToxNode *self, void *ctx)
{
    ToxScenario *s = tox_node_get_scenario(self);
    ToxNode *bob = tox_scenario_get_node(s, NUM_HELPERS + 1);

    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));
    WAIT_UNTIL(tox_node_is_finished(bob));
}

static void bob_script(ToxNode *self, void *ctx)
{
    ToxScenario *s = tox_node_get_scenario(self);

    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));
    tox_node_log(self, "Connected to Alice, restarting");

    tox_node_reload_moved(self);
    const uint64_t restarted = tox_scenario_get_time(s);

    WAIT_UNTIL(tox_node_is_friend_connected(self, 0));
    const uint64_t took = tox_scenario_get_time(s) - restarted;
    tox_node_log(self, "Connected to Alice %u ms after the restart", (unsigned)took);
    ck_assert_msg(took < RECONNECT_TIMEOUT_MS, "took %u ms to connect again", (unsigned)took);
}

static void helper_script(ToxNode *self, void *ctx)
{
    ToxScenario *s = tox_node_get_scenario(self);
    // Node order: helpers first, then Alice and Bob.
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

    ToxNode *helpers[NUM_HELPERS];

    for (uint32_t i = 0; i < NUM_HELPERS; ++i) {
        char alias[16];
        snprintf(alias, sizeof(alias), "Helper%u", (unsigned)i);
        helpers[i] = tox_scenario_add_node_ex(s, alias, helper_script, nullptr, 0, opts);

        if (i > 0) {
            tox_node_bootstrap(helpers[i], helpers[0]);
        }
    }

    ToxNode *alice = tox_scenario_add_node_ex(s, "Alice", alice_script, nullptr, 0, opts);
    ToxNode *bob = tox_scenario_add_node_ex(s, "Bob", bob_script, nullptr, 0, opts);
    tox_options_free(opts);

    tox_node_bootstrap(alice, helpers[0]);
    tox_node_bootstrap(bob, helpers[0]);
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

#undef RECONNECT_TIMEOUT_MS
#undef NUM_HELPERS
