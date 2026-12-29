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

struct LanAddress {
    const char *ip;
    bool is_private;
};

class TcpLanRelays : public ::testing::TestWithParam<LanAddress> {
protected:
    void SetUp() override
    {
        ASSERT_NE(tox_, nullptr);
        ASSERT_TRUE(addr_parse_ip(GetParam().ip, &ip_port_.ip));
        ip_port_.port = net_htons(33445);

        uint8_t peer_pk[CRYPTO_PUBLIC_KEY_SIZE];
        random_bytes(&node_->c_random, peer_pk, sizeof(peer_pk));
        connection_ = new_tcp_connection_to(tcp_c_, peer_pk, 0);
        ASSERT_NE(connection_, -1);
        random_bytes(&node_->c_random, relay_pk_, sizeof(relay_pk_));
    }

    tox::test::Simulation sim_{1};
    std::unique_ptr<tox::test::SimulatedNode> node_ = sim_.create_node();
    tox::test::SimulatedNode::ToxPtr tox_ = node_->create_tox();
    TCP_Connections *tcp_c_ = nc_get_tcp_c(tox_->m->net_crypto);
    int connection_ = -1;
    IP_Port ip_port_ = {};
    uint8_t relay_pk_[CRYPTO_PUBLIC_KEY_SIZE];
};

TEST_P(TcpLanRelays, AreOnlyAcceptedFromPeersIfPrivate)
{
    EXPECT_EQ(add_tcp_relay_connection(tcp_c_, connection_, &ip_port_, relay_pk_),
        GetParam().is_private ? 0 : -1);
    EXPECT_EQ(tcp_connections_count(tcp_c_), GetParam().is_private ? 1 : 0);
}

TEST_P(TcpLanRelays, CanBeSharedWithPeersIfWeAddedThem)
{
    ASSERT_EQ(add_tcp_relay_global(tcp_c_, &ip_port_, relay_pk_), 0);
    EXPECT_EQ(add_tcp_relay_connection(tcp_c_, connection_, &ip_port_, relay_pk_), 0);
}

INSTANTIATE_TEST_SUITE_P(Addresses, TcpLanRelays,
    ::testing::Values(LanAddress{"10.0.0.99", true}, LanAddress{"172.16.0.1", true},
        LanAddress{"192.168.1.1", true}, LanAddress{"100.64.0.1", true},
        LanAddress{"fd00::1", true}, LanAddress{"::ffff:10.0.0.99", true},
        LanAddress{"127.0.0.1", false}, LanAddress{"::1", false},
        LanAddress{"::ffff:127.0.0.1", false}, LanAddress{"169.254.0.1", false},
        LanAddress{"169.254.169.254", false}, LanAddress{"::ffff:169.254.169.254", false},
        LanAddress{"fe80::1", false}, LanAddress{"0.0.0.0", false}, LanAddress{"0.0.0.1", false},
        LanAddress{"::ffff:0.0.0.0", false}, LanAddress{"::", false}));

}  // namespace
