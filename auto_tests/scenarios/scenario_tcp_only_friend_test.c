/* Tests that two friends without UDP connect through a TCP relay soon after
 * they both get online. The relays come with the first DHT key exchange. The
 * next exchange is 30 seconds later.
 */

#include "framework/framework.h"

#define RELAY_TCP_PORT 33813
#define NUM_PEERS 2
#define CONNECT_TIMEOUT_MS 15000

typedef struct {
    bool online;
} State;

static void peer_script(ToxNode *self, void *ctx)
{
    State *state = (State *)ctx;
    ToxScenario *s = tox_node_get_scenario(self);
    // The relay is node 0, the peers are nodes 1 and 2.
    const State *peer_state = (const State *)tox_node_get_peer_ctx(
                                  tox_scenario_get_node(s, 3 - tox_node_get_index(self)));

    tox_node_wait_for_self_connected(self);
    state->online = true;
    WAIT_UNTIL(peer_state->online);
    const uint64_t both_online = tox_scenario_get_time(s);

    tox_node_wait_for_friend_connected(self, 0);
    const uint64_t took = tox_scenario_get_time(s) - both_online;
    tox_node_log(self, "Connected to the friend %u ms after we both got online", (unsigned)took);
    ck_assert_msg(took < CONNECT_TIMEOUT_MS, "took %u ms to connect", (unsigned)took);
}

static void relay_script(ToxNode *self, void *ctx)
{
    ToxScenario *s = tox_node_get_scenario(self);

    while (tox_scenario_is_running(self)) {
        bool all_finished = true;

        for (uint32_t i = 0; i < NUM_PEERS; ++i) {
            if (!tox_node_is_finished(tox_scenario_get_node(s, i + 1))) {
                all_finished = false;
                break;
            }
        }

        if (all_finished) {
            break;
        }

        tox_scenario_yield(self);
    }
}

int main(int argc, char *argv[])
{
    ToxScenario *s = tox_scenario_new(argc, argv, 120000);

    struct Tox_Options *opts_relay = tox_options_new(nullptr);
    tox_options_set_tcp_port(opts_relay, RELAY_TCP_PORT);
    tox_options_set_ipv6_enabled(opts_relay, false);
    tox_options_set_local_discovery_enabled(opts_relay, false);
    ToxNode *relay = tox_scenario_add_node_ex(s, "Relay", relay_script, nullptr, 0, opts_relay);
    tox_options_free(opts_relay);

    uint8_t relay_dht_id[TOX_PUBLIC_KEY_SIZE];
    tox_self_get_dht_id(tox_node_get_tox(relay), relay_dht_id);

    const uint16_t relay_tcp_port = tox_self_get_tcp_port(tox_node_get_tox(relay), nullptr);

    struct Tox_Options *opts_peer = tox_options_new(nullptr);
    tox_options_set_udp_enabled(opts_peer, false);
    tox_options_set_ipv6_enabled(opts_peer, false);
    tox_options_set_local_discovery_enabled(opts_peer, false);

    State states[NUM_PEERS] = {{0}};
    ToxNode *peers[NUM_PEERS];
    const char *const aliases[NUM_PEERS] = {"Alice", "Bob"};

    for (uint32_t i = 0; i < NUM_PEERS; ++i) {
        peers[i] = tox_scenario_add_node_ex(s, aliases[i], peer_script, &states[i], sizeof(State), opts_peer);

        ck_assert(tox_add_tcp_relay(tox_node_get_tox(peers[i]), "127.0.0.1", relay_tcp_port, relay_dht_id, nullptr));
        // Bootstrap anyway: the onion needs path nodes.
        tox_node_bootstrap(peers[i], relay);
    }

    tox_options_free(opts_peer);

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
#undef NUM_PEERS
#undef RELAY_TCP_PORT
