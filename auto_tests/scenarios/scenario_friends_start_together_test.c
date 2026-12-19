/* Tests that two friends who start at the same time connect soon. Each finds
 * the other only once the other is announced, so announcing has to be quick.
 */

#include <stdio.h>

#include "framework/framework.h"

#define NUM_HELPERS 8
#define NUM_PEERS 2
#define HELPERS_ONLINE_MS 10000
#define CONNECT_TIMEOUT_MS 5000

static void peer_script(ToxNode *self, void *ctx)
{
    ToxScenario *s = tox_node_get_scenario(self);

    // The peers are offline at first. They start together once the helpers
    // have found each other.
    for (uint32_t i = 0; i < HELPERS_ONLINE_MS / TOX_SCENARIO_TICK_MS; ++i) {
        tox_scenario_yield(self);
    }

    tox_node_set_offline(self, false);
    const uint64_t started = tox_scenario_get_time(s);

    tox_node_wait_for_friend_connected(self, 0);
    const uint64_t took = tox_scenario_get_time(s) - started;
    tox_node_log(self, "Connected to the friend %u ms after we started", (unsigned)took);
    ck_assert_msg(took < CONNECT_TIMEOUT_MS, "took %u ms to connect", (unsigned)took);
}

static void helper_script(ToxNode *self, void *ctx)
{
    ToxScenario *s = tox_node_get_scenario(self);
    // Node order: helpers first, peers last.
    ToxNode *alice = tox_scenario_get_node(s, NUM_HELPERS);
    ToxNode *bob = tox_scenario_get_node(s, NUM_HELPERS + 1);

    WAIT_UNTIL(tox_node_is_finished(alice) && tox_node_is_finished(bob));
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 120000);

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

    ToxNode *peers[NUM_PEERS];
    const char *const aliases[NUM_PEERS] = {"Alice", "Bob"};

    for (uint32_t i = 0; i < NUM_PEERS; ++i) {
        peers[i] = tox_scenario_add_node_ex(s, aliases[i], peer_script, nullptr, 0, opts);
        tox_node_bootstrap(peers[i], helpers[0]);
        tox_node_set_offline(peers[i], true);
    }

    tox_options_free(opts);

    tox_node_friend_add(peers[0], peers[1]);
    tox_node_friend_add(peers[1], peers[0]);

    const ToxScenarioStatus res = tox_scenario_run(s);

    if (res != TOX_SCENARIO_DONE) {
        tox_scenario_log(s, "Test failed with status %u", res);
        return 1;
    }

    tox_scenario_free(s);
    return 0;
}

#undef CONNECT_TIMEOUT_MS
#undef HELPERS_ONLINE_MS
#undef NUM_PEERS
#undef NUM_HELPERS
