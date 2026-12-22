#include "TCP_connection.h"

#include <gtest/gtest.h>

#include <memory>

#include "../testing/support/public/simulation.hh"
#include "Messenger.h"
#include "crypto_core.h"
#include "net_crypto.h"
#include "network.h"
#include "tox.h"
#include "tox_struct.h"

namespace {

TEST(TCP_connection, OpensNoMoreRelaysThanAConnectionCanUse)
{
    tox::test::Simulation sim{1};
    auto node = sim.create_node();
    auto tox = node->create_tox();
    ASSERT_NE(tox, nullptr);
    TCP_Connections *tcp_c = nc_get_tcp_c(tox->m->net_crypto);

    uint8_t peer_pk[CRYPTO_PUBLIC_KEY_SIZE];
    random_bytes(&node->c_random, peer_pk, sizeof(peer_pk));
    const int connection = new_tcp_connection_to(tcp_c, peer_pk, 0);
    ASSERT_NE(connection, -1);

    IP_Port ip_port = {};
    ip_port.ip.type = IP_TYPE_V4;
    ip_port.ip.value.v4.uint32 = net_htonl(0x0a000002);
    ip_port.port = net_htons(33445);

    for (int i = 0; i < 100; ++i) {
        uint8_t relay_pk[CRYPTO_PUBLIC_KEY_SIZE];
        random_bytes(&node->c_random, relay_pk, sizeof(relay_pk));
        EXPECT_EQ(add_tcp_relay_connection(tcp_c, connection, &ip_port, relay_pk),
            i < MAX_FRIEND_TCP_CONNECTIONS ? 0 : -1);
    }

    EXPECT_EQ(tcp_connections_count(tcp_c), MAX_FRIEND_TCP_CONNECTIONS);
}

}  // namespace
